%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang BIP-352 Silent Payments for secp256k1.
%%%
%%% Implements Bech32m Silent Payment address encoding/decoding (`sp1...` /
%%% `tsp1...`), labeled spend key derivation, sender input key aggregation and
%%% output derivation, and receiver transaction scanning with tweak recovery.
%%%
%%% Reference:
%%%   BIP-352: https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_silent_payments).

-typing([eqwalizer]).

-include("ecu_secp256k1.hrl").

-export([
  encode_address/3,
  encode_address/4,
  decode_address/1,
  create_label_scalar/2,
  create_label/3,
  create_labeled_address/4,
  aggregate_input_private_keys/1,
  aggregate_input_pubkeys/1,
  input_hash/2,
  create_outputs/3,
  scan_outputs/6,
  derive_spend_key/2
]).

-type network() :: mainnet | testnet | regtest.
-type secret_key() :: <<_:256>>.
-type compressed_pubkey() :: <<_:264>>.
-type xonly_pubkey() :: <<_:256>>.
-type outpoint() :: <<_:288>>.
-type input_key() :: {secret_key(), boolean()}.
-type scan_match() :: #{
  output := xonly_pubkey(),
  tweak := <<_:256>>,
  label := <<_:256>> | undefined
}.

-export_type([
  network/0,
  secret_key/0,
  compressed_pubkey/0,
  xonly_pubkey/0,
  outpoint/0,
  input_key/0,
  scan_match/0
]).

%% ===================================================================
%% Address Encoding & Decoding
%% ===================================================================

%% @doc Encodes a version-0 BIP-352 Silent Payment address (sp1.../tsp1...).
-spec encode_address(compressed_pubkey(), compressed_pubkey(), network()) ->
  {ok, binary()} | {error, atom()}.
encode_address(ScanPK, SpendPK, Network) ->
  encode_address(0, ScanPK, SpendPK, Network).

%% @doc Encodes a BIP-352 Silent Payment address for a given version (0 supported).
-spec encode_address(non_neg_integer(), compressed_pubkey(), compressed_pubkey(), network()) ->
  {ok, binary()} | {error, atom()}.
encode_address(0, ScanPK, SpendPK, Network) when is_binary(ScanPK), is_binary(SpendPK) ->
  case {parse_compressed_point(ScanPK), parse_compressed_point(SpendPK), network_hrp(Network)} of
    {{ok, _}, {ok, _}, {ok, Hrp}} ->
      Payload = <<ScanPK:33/binary, SpendPK:33/binary>>,
      case ecu_bech32:convert_bits(Payload, 8, 5, true) of
        {ok, Converted} ->
          Data5Bit = <<0:8, Converted/binary>>,
          ecu_bech32:encode(Hrp, Data5Bit, bech32m);
        {error, Reason} ->
          {error, Reason}
      end;
    {{error, Reason}, _, _} ->
      {error, Reason};
    {_, {error, Reason}, _} ->
      {error, Reason};
    {_, _, {error, Reason}} ->
      {error, Reason}
  end;
encode_address(Version, _ScanPK, _SpendPK, _Network) when is_integer(Version) ->
  {error, unsupported_version};
encode_address(_Version, _ScanPK, _SpendPK, _Network) ->
  {error, invalid_argument}.

%% @doc Decodes and validates a BIP-352 Silent Payment Bech32m address.
-spec decode_address(binary() | string()) ->
  {ok, #{
    version := 0,
    scan_pubkey := compressed_pubkey(),
    spend_pubkey := compressed_pubkey(),
    network := mainnet | testnet | regtest
  }}
  | {error, atom()}.
decode_address(Addr) when is_binary(Addr); is_list(Addr) ->
  case ecu_bech32:decode_lenient(Addr) of
    {ok, {Hrp, Data5Bit, bech32m}} ->
      case hrp_network(Hrp) of
        {ok, Network} ->
          case Data5Bit of
            <<0:8, Rest5Bit/binary>> when byte_size(Rest5Bit) > 0 ->
              case ecu_bech32:convert_bits(Rest5Bit, 5, 8, false) of
                {ok, <<ScanPK:33/binary, SpendPK:33/binary>>} ->
                  case {parse_compressed_point(ScanPK), parse_compressed_point(SpendPK)} of
                    {{ok, _}, {ok, _}} ->
                      {ok, #{
                        version => 0,
                        scan_pubkey => ScanPK,
                        spend_pubkey => SpendPK,
                        network => Network
                      }};
                    _ ->
                      {error, invalid_pubkey}
                  end;
                {ok, _OtherLen} ->
                  {error, invalid_payload_length};
                {error, Reason} ->
                  {error, Reason}
              end;
            <<Version:8, _/binary>> when Version =/= 0 ->
              {error, unsupported_version};
            _ ->
              {error, invalid_payload_length}
          end;
        {error, Reason} ->
          {error, Reason}
      end;
    {ok, {_Hrp, _Data5Bit, bech32}} ->
      {error, invalid_checksum_variant};
    {error, Reason} ->
      {error, Reason}
  end;
decode_address(_) ->
  {error, invalid_argument}.

%% ===================================================================
%% Labels
%% ===================================================================

%% @doc Computes the BIP-352 label tweak scalar m = H_label(b_scan || ser32(M)).
-spec create_label_scalar(secret_key(), non_neg_integer()) ->
  {ok, <<_:256>>} | {error, atom()}.
create_label_scalar(ScanSK, M) when
  is_binary(ScanSK), byte_size(ScanSK) =:= 32, is_integer(M), M >= 0, M < 16#100000000
->
  case parse_scalar(ScanSK) of
    {ok, _} ->
      Hash = ecu_schnorr:tagged_hash(
        <<"BIP0352/Label">>, <<ScanSK:32/binary, M:32/big-unsigned-integer>>
      ),
      <<ScalarInt:256/big-unsigned-integer>> = Hash,
      case ScalarInt > 0 andalso ScalarInt < ?N of
        true -> {ok, Hash};
        false -> {error, invalid_scalar}
      end;
    {error, Reason} ->
      {error, Reason}
  end;
create_label_scalar(_ScanSK, _M) ->
  {error, invalid_argument}.

%% @doc Derives the labeled spend public key B_m = B_spend + m * G.
-spec create_label(secret_key(), compressed_pubkey(), non_neg_integer()) ->
  {ok, compressed_pubkey(), <<_:256>>} | {error, atom()}.
create_label(ScanSK, SpendPK, M) ->
  case {create_label_scalar(ScanSK, M), parse_compressed_point(SpendPK)} of
    {{ok, LabelScalarBin}, {ok, SpendPt}} ->
      <<LabelScalar:256/big-unsigned-integer>> = LabelScalarBin,
      TweakPt = ecu_secp256k1:scalar_mul_base(LabelScalar),
      case ecu_secp256k1:p_add(SpendPt, TweakPt) of
        {0, 0} ->
          {error, point_at_infinity};
        BmPt ->
          {ok, ecu_secp256k1:compress(BmPt), LabelScalarBin}
      end;
    {{error, Reason}, _} ->
      {error, Reason};
    {_, {error, Reason}} ->
      {error, Reason}
  end.

%% @doc Derives a labeled Silent Payment address for label index M.
-spec create_labeled_address(secret_key(), compressed_pubkey(), non_neg_integer(), network()) ->
  {ok, binary()} | {error, atom()}.
create_labeled_address(ScanSK, SpendPK, M, Network) ->
  case parse_scalar(ScanSK) of
    {ok, ScanScalar} ->
      ScanPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(ScanScalar)),
      case create_label(ScanSK, SpendPK, M) of
        {ok, BmPK, _LabelScalar} ->
          encode_address(ScanPK, BmPK, Network);
        {error, Reason} ->
          {error, Reason}
      end;
    {error, Reason} ->
      {error, Reason}
  end.

%% ===================================================================
%% Input Aggregation & Hashing
%% ===================================================================

%% @doc Aggregates eligible input secret keys, negating odd-y Taproot keys.
-spec aggregate_input_private_keys([input_key()]) ->
  {ok, <<_:256>>} | {error, atom()}.
aggregate_input_private_keys([]) ->
  {error, empty_inputs};
aggregate_input_private_keys(InputKeys) when is_list(InputKeys) ->
  aggregate_priv_loop(InputKeys, 0);
aggregate_input_private_keys(_) ->
  {error, invalid_argument}.

-spec aggregate_priv_loop([input_key()], non_neg_integer()) ->
  {ok, <<_:256>>} | {error, atom()}.
aggregate_priv_loop([], 0) ->
  {error, zero_sum_key};
aggregate_priv_loop([], Acc) ->
  {ok, <<Acc:256/big-unsigned-integer>>};
aggregate_priv_loop([{SK, IsTaproot} | Rest], Acc) when is_boolean(IsTaproot) ->
  case parse_scalar(SK) of
    {ok, Scalar} ->
      EffScalar =
        case IsTaproot of
          true ->
            {_X, Y} = ecu_secp256k1:scalar_mul_base(Scalar),
            case Y rem 2 of
              1 -> ?N - Scalar;
              0 -> Scalar
            end;
          false ->
            Scalar
        end,
      aggregate_priv_loop(Rest, (Acc + EffScalar) rem ?N);
    {error, Reason} ->
      {error, Reason}
  end;
aggregate_priv_loop(_, _Acc) ->
  {error, invalid_argument}.

%% @doc Sums eligible input public keys into A_sum.
-spec aggregate_input_pubkeys([compressed_pubkey()]) ->
  {ok, compressed_pubkey()} | {error, atom()}.
aggregate_input_pubkeys([]) ->
  {error, empty_inputs};
aggregate_input_pubkeys(PubKeys) when is_list(PubKeys) ->
  aggregate_pub_loop(PubKeys, {0, 0});
aggregate_input_pubkeys(_) ->
  {error, invalid_argument}.

-spec aggregate_pub_loop([compressed_pubkey()], ecu_secp256k1:pt_affine()) ->
  {ok, compressed_pubkey()} | {error, atom()}.
aggregate_pub_loop([], {0, 0}) ->
  {error, zero_sum_key};
aggregate_pub_loop([], AccPt) ->
  {ok, ecu_secp256k1:compress(AccPt)};
aggregate_pub_loop([PK | Rest], AccPt) ->
  case parse_compressed_point(PK) of
    {ok, Pt} ->
      NewAcc =
        case AccPt of
          {0, 0} -> Pt;
          _ -> ecu_secp256k1:p_add(AccPt, Pt)
        end,
      aggregate_pub_loop(Rest, NewAcc);
    {error, Reason} ->
      {error, Reason}
  end.

%% @doc Computes input_hash = H_inputs(smallest_outpoint || A_sum).
-spec input_hash([outpoint()], compressed_pubkey()) ->
  {ok, <<_:256>>} | {error, atom()}.
input_hash([], _SumPK) ->
  {error, empty_outpoints};
input_hash(Outpoints, SumPK) when is_list(Outpoints), is_binary(SumPK) ->
  case {validate_outpoints(Outpoints), parse_compressed_point(SumPK)} of
    {ok, {ok, _}} ->
      SmallestOutpoint = lists:min(Outpoints),
      Hash = ecu_schnorr:tagged_hash(
        <<"BIP0352/Inputs">>, <<SmallestOutpoint:36/binary, SumPK:33/binary>>
      ),
      <<H:256/big-unsigned-integer>> = Hash,
      case H > 0 andalso H < ?N of
        true -> {ok, Hash};
        false -> {error, invalid_scalar}
      end;
    {{error, Reason}, _} ->
      {error, Reason};
    {_, {error, Reason}} ->
      {error, Reason}
  end;
input_hash(_, _) ->
  {error, invalid_argument}.

%% ===================================================================
%% Sending (Output Creation)
%% ===================================================================

%% @doc Derives Taproot x-only output public keys for a list of Silent Payment addresses.
%% Returns a map from each recipient address binary to its ordered list of 32-byte x-only keys.
-spec create_outputs([input_key()], [outpoint()], [binary()]) ->
  {ok, #{binary() => [xonly_pubkey()]}} | {error, atom()}.
create_outputs(InputKeys, Outpoints, Recipients) when
  is_list(InputKeys), is_list(Outpoints), is_list(Recipients)
->
  case aggregate_input_private_keys(InputKeys) of
    {ok, <<ASum:256/big-unsigned-integer>>} ->
      ASumPt = ecu_secp256k1:scalar_mul_base(ASum),
      ASumComp = ecu_secp256k1:compress(ASumPt),
      case input_hash(Outpoints, ASumComp) of
        {ok, <<H:256/big-unsigned-integer>>} ->
          PartialSecret = (ASum * H) rem ?N,
          case PartialSecret of
            0 ->
              {error, zero_partial_secret};
            _ ->
              case decode_recipients(Recipients, #{}) of
                {ok, Groups} ->
                  derive_groups(maps:to_list(Groups), PartialSecret, #{});
                {error, Reason} ->
                  {error, Reason}
              end
          end;
        {error, Reason} ->
          {error, Reason}
      end;
    {error, Reason} ->
      {error, Reason}
  end;
create_outputs(_, _, _) ->
  {error, invalid_argument}.

-spec decode_recipients(
  [binary()],
  #{compressed_pubkey() => [{binary(), compressed_pubkey()}]}
) -> {ok, #{compressed_pubkey() => [{binary(), compressed_pubkey()}]}} | {error, atom()}.
decode_recipients([], Groups) ->
  {ok, Groups};
decode_recipients([Addr | Rest], Groups) ->
  case decode_address(Addr) of
    {ok, #{scan_pubkey := ScanPK, spend_pubkey := SpendPK}} ->
      AddrBin = iolist_to_binary(Addr),
      Existing = maps:get(ScanPK, Groups, []),
      decode_recipients(Rest, Groups#{ScanPK => Existing ++ [{AddrBin, SpendPK}]});
    {error, Reason} ->
      {error, Reason}
  end.

-spec derive_groups(
  [{compressed_pubkey(), [{binary(), compressed_pubkey()}]}],
  pos_integer(),
  #{binary() => [xonly_pubkey()]}
) -> {ok, #{binary() => [xonly_pubkey()]}} | {error, atom()}.
derive_groups([], _PartialSecret, Acc) ->
  {ok, Acc};
derive_groups([{ScanPK, RecipList} | Rest], PartialSecret, Acc) ->
  {ok, ScanPt} = parse_compressed_point(ScanPK),
  case ecu_secp256k1:scalar_mul(PartialSecret, ScanPt) of
    {0, 0} ->
      {error, point_at_infinity};
    SharedPt ->
      SharedComp = ecu_secp256k1:compress(SharedPt),
      case derive_group_outputs(RecipList, SharedComp, 0, Acc) of
        {ok, NewAcc} -> derive_groups(Rest, PartialSecret, NewAcc);
        {error, Reason} -> {error, Reason}
      end
  end.

-spec derive_group_outputs(
  [{binary(), compressed_pubkey()}],
  compressed_pubkey(),
  non_neg_integer(),
  #{binary() => [xonly_pubkey()]}
) -> {ok, #{binary() => [xonly_pubkey()]}} | {error, atom()}.
derive_group_outputs([], _SharedComp, _K, Acc) ->
  {ok, Acc};
derive_group_outputs([{AddrBin, SpendPK} | Rest], SharedComp, K, Acc) ->
  case compute_tweak_scalar(SharedComp, K) of
    {ok, Tk} ->
      {ok, SpendPt} = parse_compressed_point(SpendPK),
      case ecu_secp256k1:p_add(SpendPt, ecu_secp256k1:scalar_mul_base(Tk)) of
        {0, 0} ->
          {error, point_at_infinity};
        {Px, _Py} ->
          XOnly = <<Px:256/big-unsigned-integer>>,
          Prev = maps:get(AddrBin, Acc, []),
          derive_group_outputs(Rest, SharedComp, K + 1, Acc#{AddrBin => Prev ++ [XOnly]})
      end;
    {error, Reason} ->
      {error, Reason}
  end.

%% ===================================================================
%% Receiving (Transaction Scanning)
%% ===================================================================

%% @doc Scans candidate Taproot x-only outputs for Silent Payments belonging to the receiver.
%% `LabelIndices` is a list of label integers `m` (e.g. `[0]` for change, `[0, 1, 2]` etc.).
-spec scan_outputs(
  secret_key(),
  compressed_pubkey(),
  [non_neg_integer()],
  [compressed_pubkey()],
  [outpoint()],
  [xonly_pubkey()]
) -> {ok, [scan_match()]} | {error, atom()}.
scan_outputs(ScanSK, SpendPK, LabelIndices, InputPKs, Outpoints, CandidateOutputs) when
  is_binary(ScanSK),
  is_binary(SpendPK),
  is_list(LabelIndices),
  is_list(InputPKs),
  is_list(Outpoints),
  is_list(CandidateOutputs)
->
  case
    {
      parse_scalar(ScanSK),
      parse_compressed_point(SpendPK),
      validate_candidates(CandidateOutputs),
      build_label_map(ScanSK, LabelIndices, #{})
    }
  of
    {{ok, ScanScalar}, {ok, SpendPt}, ok, {ok, LabelMap}} ->
      case aggregate_input_pubkeys(InputPKs) of
        {ok, ASumComp} ->
          case input_hash(Outpoints, ASumComp) of
            {ok, <<H:256/big-unsigned-integer>>} ->
              {ok, ASumPt} = parse_compressed_point(ASumComp),
              case ecu_secp256k1:scalar_mul(H, ASumPt) of
                {0, 0} ->
                  {error, point_at_infinity};
                TweakDataPt ->
                  case ecu_secp256k1:scalar_mul(ScanScalar, TweakDataPt) of
                    {0, 0} ->
                      {error, point_at_infinity};
                    SharedPt ->
                      SharedComp = ecu_secp256k1:compress(SharedPt),
                      scan_loop(SharedComp, SpendPt, LabelMap, CandidateOutputs, 0, [])
                  end
              end;
            {error, Reason} ->
              {error, Reason}
          end;
        {error, Reason} ->
          {error, Reason}
      end;
    {{error, Reason}, _, _, _} ->
      {error, Reason};
    {_, {error, Reason}, _, _} ->
      {error, Reason};
    {_, _, {error, Reason}, _} ->
      {error, Reason};
    {_, _, _, {error, Reason}} ->
      {error, Reason}
  end;
scan_outputs(_, _, _, _, _, _) ->
  {error, invalid_argument}.

-spec scan_loop(
  compressed_pubkey(),
  ecu_secp256k1:pt_affine(),
  #{ecu_secp256k1:pt_affine() => <<_:256>>},
  [xonly_pubkey()],
  non_neg_integer(),
  [scan_match()]
) -> {ok, [scan_match()]} | {error, atom()}.
scan_loop(_SharedComp, _SpendPt, _LabelMap, [], _K, Acc) ->
  {ok, lists:reverse(Acc)};
scan_loop(SharedComp, SpendPt, LabelMap, Candidates, K, Acc) ->
  case compute_tweak_scalar(SharedComp, K) of
    {ok, Tk} ->
      case ecu_secp256k1:p_add(SpendPt, ecu_secp256k1:scalar_mul_base(Tk)) of
        {0, 0} ->
          {error, point_at_infinity};
        {Px, _Py} = PkPt ->
          PkXOnly = <<Px:256/big-unsigned-integer>>,
          case lists:member(PkXOnly, Candidates) of
            true ->
              Match = #{
                output => PkXOnly,
                tweak => <<Tk:256/big-unsigned-integer>>,
                label => undefined
              },
              scan_loop(SharedComp, SpendPt, LabelMap, Candidates, K + 1, [Match | Acc]);
            false ->
              case match_labeled_candidate(Candidates, PkPt, Tk, LabelMap) of
                {ok, Match} ->
                  scan_loop(SharedComp, SpendPt, LabelMap, Candidates, K + 1, [Match | Acc]);
                none ->
                  {ok, lists:reverse(Acc)};
                {error, Reason} ->
                  {error, Reason}
              end
          end
      end;
    {error, Reason} ->
      {error, Reason}
  end.

-spec match_labeled_candidate(
  [xonly_pubkey()],
  ecu_secp256k1:pt_affine(),
  pos_integer(),
  #{ecu_secp256k1:pt_affine() => <<_:256>>}
) -> {ok, scan_match()} | none | {error, atom()}.
match_labeled_candidate([], _PkPt, _Tk, _LabelMap) ->
  none;
match_labeled_candidate([CandXOnly | Rest], PkPt, Tk, LabelMap) ->
  case map_size(LabelMap) of
    0 ->
      none;
    _ ->
      case ecu_schnorr:lift_x(CandXOnly) of
        {ok, EvenPt} ->
          OddPt = ecu_secp256k1:p_neg(EvenPt),
          NegPk = ecu_secp256k1:p_neg(PkPt),
          DiffEven = ecu_secp256k1:p_add(EvenPt, NegPk),
          DiffOdd = ecu_secp256k1:p_add(OddPt, NegPk),
          case find_label_diff([DiffEven, DiffOdd], LabelMap) of
            {ok, <<LabelInt:256/big-unsigned-integer>> = LabelBin} ->
              CombinedTweak = (Tk + LabelInt) rem ?N,
              {ok, #{
                output => CandXOnly,
                tweak => <<CombinedTweak:256/big-unsigned-integer>>,
                label => LabelBin
              }};
            none ->
              match_labeled_candidate(Rest, PkPt, Tk, LabelMap)
          end;
        error ->
          {error, invalid_output_pubkey}
      end
  end.

-spec find_label_diff(
  [ecu_secp256k1:pt_affine()],
  #{ecu_secp256k1:pt_affine() => <<_:256>>}
) -> {ok, <<_:256>>} | none.
find_label_diff([], _LabelMap) ->
  none;
find_label_diff([Diff | Rest], LabelMap) ->
  case maps:find(Diff, LabelMap) of
    {ok, LabelBin} -> {ok, LabelBin};
    error -> find_label_diff(Rest, LabelMap)
  end.

%% @doc Computes the full spending private key (b_spend + tweak) mod n.
-spec derive_spend_key(secret_key(), <<_:256>>) ->
  {ok, secret_key()} | {error, atom()}.
derive_spend_key(SpendSK, Tweak) when is_binary(SpendSK), is_binary(Tweak) ->
  case {parse_scalar(SpendSK), parse_scalar(Tweak)} of
    {{ok, BSpend}, {ok, T}} ->
      Sum = (BSpend + T) rem ?N,
      case Sum of
        0 -> {error, zero_spend_key};
        _ -> {ok, <<Sum:256/big-unsigned-integer>>}
      end;
    {{error, Reason}, _} ->
      {error, Reason};
    {_, {error, Reason}} ->
      {error, Reason}
  end;
derive_spend_key(_, _) ->
  {error, invalid_argument}.

%% ===================================================================
%% Internal Helpers
%% ===================================================================

-spec compute_tweak_scalar(compressed_pubkey(), non_neg_integer()) ->
  {ok, pos_integer()} | {error, atom()}.
compute_tweak_scalar(SharedComp, K) ->
  Hash = ecu_schnorr:tagged_hash(
    <<"BIP0352/SharedSecret">>, <<SharedComp:33/binary, K:32/big-unsigned-integer>>
  ),
  <<Tk:256/big-unsigned-integer>> = Hash,
  case Tk > 0 andalso Tk < ?N of
    true -> {ok, Tk};
    false -> {error, invalid_scalar}
  end.

-spec build_label_map(secret_key(), [non_neg_integer()], #{ecu_secp256k1:pt_affine() => <<_:256>>}) ->
  {ok, #{ecu_secp256k1:pt_affine() => <<_:256>>}} | {error, atom()}.
build_label_map(_ScanSK, [], Acc) ->
  {ok, Acc};
build_label_map(ScanSK, [M | Rest], Acc) ->
  case create_label_scalar(ScanSK, M) of
    {ok, <<LabelInt:256/big-unsigned-integer>> = LabelBin} ->
      MgPt = ecu_secp256k1:scalar_mul_base(LabelInt),
      build_label_map(ScanSK, Rest, Acc#{MgPt => LabelBin});
    {error, Reason} ->
      {error, Reason}
  end.

-spec parse_scalar(binary()) -> {ok, pos_integer()} | {error, atom()}.
parse_scalar(<<S:256/big-unsigned-integer>>) when S > 0, S < ?N ->
  {ok, S};
parse_scalar(_) ->
  {error, invalid_scalar}.

-spec parse_compressed_point(binary()) ->
  {ok, ecu_secp256k1:pt_affine()} | {error, atom()}.
parse_compressed_point(<<Prefix:8, _X:256>> = Bin) when Prefix =:= 2; Prefix =:= 3 ->
  try ecu_secp256k1:decompress(Bin) of
    {0, 0} ->
      {error, point_at_infinity};
    Pt ->
      case ecu_secp256k1:on_curve(Pt) of
        true -> {ok, Pt};
        false -> {error, invalid_pubkey}
      end
  catch
    _:_ -> {error, invalid_pubkey}
  end;
parse_compressed_point(_) ->
  {error, invalid_pubkey}.

-spec validate_outpoints([binary()]) -> ok | {error, atom()}.
validate_outpoints([]) ->
  ok;
validate_outpoints([Op | Rest]) when is_binary(Op), byte_size(Op) =:= 36 ->
  validate_outpoints(Rest);
validate_outpoints(_) ->
  {error, invalid_outpoint}.

-spec validate_candidates([binary()]) -> ok | {error, atom()}.
validate_candidates([]) ->
  ok;
validate_candidates([Cand | Rest]) when is_binary(Cand), byte_size(Cand) =:= 32 ->
  case ecu_schnorr:lift_x(Cand) of
    {ok, _} -> validate_candidates(Rest);
    error -> {error, invalid_output_pubkey}
  end;
validate_candidates(_) ->
  {error, invalid_output_pubkey}.

-spec network_hrp(network()) -> {ok, binary()} | {error, atom()}.
network_hrp(mainnet) -> {ok, <<"sp">>};
network_hrp(testnet) -> {ok, <<"tsp">>};
network_hrp(regtest) -> {ok, <<"sprt">>};
network_hrp(_) -> {error, invalid_network}.

-spec hrp_network(binary()) -> {ok, network()} | {error, atom()}.
hrp_network(<<"sp">>) -> {ok, mainnet};
hrp_network(<<"tsp">>) -> {ok, testnet};
hrp_network(<<"sprt">>) -> {ok, regtest};
hrp_network(_) -> {error, invalid_hrp}.

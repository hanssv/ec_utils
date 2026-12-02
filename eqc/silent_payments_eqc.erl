%%%-------------------------------------------------------------------
%%% @doc
%%% QuickCheck properties for BIP-352 Silent Payments (`ecu_silent_payments`).
%%%
%%% Includes differential checks against `ecu_silent_payments_nif` (`silentpayments`
%%% Rust crate) as well as adversarial/negative properties for invalid addresses,
%%% boundary/out-of-range scalars, zero-sum input keys, and unrelated outputs.
%%% @end
%%%-------------------------------------------------------------------
-module(silent_payments_eqc).

-include_lib("eqc/include/eqc.hrl").

-compile([export_all, nowarn_export_all]).

%% ===================================================================
%% Generators
%% ===================================================================

gen_scalar_int() ->
  N = ecu_secp256k1:n(),
  choose(1, N - 1).

gen_sk() ->
  ?LET(K, gen_scalar_int(), <<K:256/big-unsigned-integer>>).

gen_network() ->
  oneof([mainnet, testnet, regtest]).

gen_outpoint() ->
  ?LET(
    {TxId, Vout},
    {binary(32), choose(0, 100)},
    <<TxId:32/binary, Vout:32/little-unsigned-integer>>
  ).

gen_input_key() ->
  {gen_sk(), bool()}.

input_pubkey({SK, IsTaproot}) ->
  {X, Y} = ecu_secp256k1:scalar_mul_base(SK),
  case IsTaproot of
    true ->
      %% Taproot inputs commit to the even-Y lift of the x-only public key
      {ok, EvenPt} = ecu_schnorr:lift_x(<<X:256/big-unsigned-integer>>),
      ecu_secp256k1:compress(EvenPt);
    false ->
      ecu_secp256k1:compress({X, Y})
  end.

gen_oob_scalar() ->
  N = ecu_secp256k1:n(),
  oneof([
    <<0:256>>,
    <<N:256/big-unsigned-integer>>,
    ?LET(K, choose(1, 1000), <<(N + K):256/big-unsigned-integer>>)
  ]).

%% ===================================================================
%% Properties
%% ===================================================================

prop_address_roundtrip_and_nif() ->
  ?FORALL(
    {ScanSK, SpendSK, Net},
    {gen_sk(), gen_sk(), gen_network()},
    begin
      ScanPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(ScanSK)),
      SpendPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(SpendSK)),
      {ok, Addr} = ecu_silent_payments:encode_address(ScanPK, SpendPK, Net),
      {ok, #{
        version := 0,
        scan_pubkey := DecScan,
        spend_pubkey := DecSpend,
        network := DecNet
      }} = ecu_silent_payments:decode_address(Addr),
      ExpectedNet = Net,
      NifOk =
        case ecu_silent_payments_nif:is_available() of
          true ->
            NifNet =
              case Net of
                mainnet -> <<"mainnet">>;
                testnet -> <<"testnet">>;
                regtest -> <<"regtest">>
              end,
            NifAddr = ecu_silent_payments_nif:encode_address(ScanPK, SpendPK, NifNet),
            {0, NifScan, NifSpend, _} = ecu_silent_payments_nif:decode_address(Addr),
            Addr =:= NifAddr andalso NifScan =:= ScanPK andalso NifSpend =:= SpendPK;
          false ->
            true
        end,
      DecScan =:= ScanPK andalso DecSpend =:= SpendPK andalso DecNet =:= ExpectedNet andalso NifOk
    end
  ).

prop_send_receive_roundtrip_and_nif() ->
  ?FORALL(
    {InputKeys, Outpoints, ScanSK, SpendSK, LabelChoices, ExtraOutputCount, Net},
    {
      non_empty(resize(4, list(gen_input_key()))),
      non_empty(resize(4, list(gen_outpoint()))),
      gen_sk(),
      gen_sk(),
      non_empty(resize(3, list(oneof([none, choose(0, 5)])))),
      choose(0, 2),
      oneof([mainnet, testnet])
    },
    begin
      ScanPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(ScanSK)),
      SpendPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(SpendSK)),
      InputPKs = [input_pubkey(IK) || IK <- InputKeys],
      case ecu_silent_payments:aggregate_input_private_keys(InputKeys) of
        {error, zero_sum_key} ->
          true;
        {ok, _} ->
          Recipients = lists:map(
            fun
              (none) ->
                {ok, A} = ecu_silent_payments:encode_address(ScanPK, SpendPK, Net),
                A;
              (M) ->
                {ok, A} = ecu_silent_payments:create_labeled_address(ScanSK, SpendPK, M, Net),
                A
            end,
            LabelChoices
          ),
          {ok, OutMap} = ecu_silent_payments:create_outputs(InputKeys, Outpoints, Recipients),
          ExpectedOutputs = lists:usort(lists:append(maps:values(OutMap))),

          Distractors = [
            maps:get(public, ecu_schnorr:sign_keypair())
           || _ <- lists:seq(1, ExtraOutputCount)
          ],
          AllCandidates = ExpectedOutputs ++ Distractors,

          UsedLabels = lists:usort([0 | [M || M <- LabelChoices, M =/= none]]),
          {ok, Matches} = ecu_silent_payments:scan_outputs(
            ScanSK, SpendPK, UsedLabels, InputPKs, Outpoints, AllCandidates
          ),
          MatchedOutputs = lists:usort([maps:get(output, M) || M <- Matches]),

          SpendOk = lists:all(
            fun(#{output := OutX, tweak := Tweak}) ->
              case ecu_silent_payments:derive_spend_key(SpendSK, Tweak) of
                {ok, FullSK} ->
                  Msg = <<"eqc-sp-spend">>,
                  Sig = ecu_schnorr:sign(Msg, FullSK),
                  ecu_schnorr:verify(Sig, Msg, OutX);
                _ ->
                  false
              end
            end,
            Matches
          ),

          NifOk =
            case ecu_silent_payments_nif:is_available() of
              true ->
                NifNet =
                  case Net of
                    mainnet -> <<"mainnet">>;
                    testnet -> <<"testnet">>
                  end,
                NifCreated = ecu_silent_payments_nif:create_outputs(
                  InputKeys, Outpoints, Recipients
                ),
                NifOutList = lists:usort(lists:append([Ps || {_, Ps} <- NifCreated])),
                NifLabels = [M || M <- UsedLabels, M > 0],
                NifScanned = ecu_silent_payments_nif:scan_outputs(
                  ScanSK, SpendPK, NifLabels, InputPKs, Outpoints, AllCandidates, NifNet
                ),
                NifMatched = lists:usort([X || {X, _, _} <- NifScanned]),
                NifOutList =:= ExpectedOutputs andalso NifMatched =:= MatchedOutputs;
              false ->
                true
            end,

          MatchedOutputs =:= ExpectedOutputs andalso SpendOk andalso NifOk
      end
    end
  ).

prop_reject_invalid_addresses() ->
  ?FORALL(
    {ScanSK, SpendSK, Kind},
    {gen_sk(), gen_sk(), oneof([bad_checksum, bech32_variant, wrong_hrp, bad_version, off_curve])},
    begin
      ScanPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(ScanSK)),
      SpendPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(SpendSK)),
      {ok, Conv} = ecu_bech32:convert_bits(<<ScanPK:33/binary, SpendPK:33/binary>>, 8, 5, true),
      BadAddr =
        case Kind of
          bad_checksum ->
            {ok, Valid} = ecu_silent_payments:encode_address(ScanPK, SpendPK, mainnet),
            Last =
              case binary:last(Valid) of
                $q -> <<"p">>;
                _ -> <<"q">>
              end,
            Prefix = binary:part(Valid, 0, byte_size(Valid) - 1),
            <<Prefix/binary, Last/binary>>;
          bech32_variant ->
            {ok, A} = ecu_bech32:encode(<<"sp">>, <<0:8, Conv/binary>>, bech32),
            A;
          wrong_hrp ->
            {ok, A} = ecu_bech32:encode(<<"bc">>, <<0:8, Conv/binary>>, bech32m),
            A;
          bad_version ->
            {ok, A} = ecu_bech32:encode(<<"sp">>, <<1:8, Conv/binary>>, bech32m),
            A;
          off_curve ->
            OffCurve = <<2:8, 0:256>>,
            {ok, BadConv} = ecu_bech32:convert_bits(
              <<OffCurve:33/binary, SpendPK:33/binary>>, 8, 5, true
            ),
            {ok, A} = ecu_bech32:encode(<<"sp">>, <<0:8, BadConv/binary>>, bech32m),
            A
        end,
      case ecu_silent_payments:decode_address(BadAddr) of
        {error, _} -> true;
        _ -> false
      end
    end
  ).

prop_reject_zero_and_oob_scalars() ->
  ?FORALL(
    {BadSK, ValidSK, M},
    {gen_oob_scalar(), gen_sk(), choose(0, 100)},
    begin
      R1 = ecu_silent_payments:create_label_scalar(BadSK, M),
      R2 = ecu_silent_payments:aggregate_input_private_keys([{BadSK, false}]),
      R3 = ecu_silent_payments:derive_spend_key(BadSK, ValidSK),
      R4 = ecu_silent_payments:derive_spend_key(ValidSK, BadSK),
      R1 =:= {error, invalid_scalar} andalso
        R2 =:= {error, invalid_scalar} andalso
        R3 =:= {error, invalid_scalar} andalso
        R4 =:= {error, invalid_scalar}
    end
  ).

prop_reject_zero_sum_inputs() ->
  ?FORALL(
    K,
    gen_scalar_int(),
    begin
      N = ecu_secp256k1:n(),
      SK1 = <<K:256/big-unsigned-integer>>,
      SK2 = <<(N - K):256/big-unsigned-integer>>,
      PK1 = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(SK1)),
      PK2 = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(SK2)),
      PrivRes = ecu_silent_payments:aggregate_input_private_keys([{SK1, false}, {SK2, false}]),
      PubRes = ecu_silent_payments:aggregate_input_pubkeys([PK1, PK2]),
      PrivRes =:= {error, zero_sum_key} andalso PubRes =:= {error, zero_sum_key}
    end
  ).

prop_scan_ignores_unrelated_outputs() ->
  ?FORALL(
    {ScanSK, SpendSK, InSK, Op, UnrelatedCount},
    {gen_sk(), gen_sk(), gen_sk(), gen_outpoint(), choose(1, 4)},
    begin
      SpendPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(SpendSK)),
      InPK = ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(InSK)),
      Unrelated = [maps:get(public, ecu_schnorr:sign_keypair()) || _ <- lists:seq(1, UnrelatedCount)],
      {ok, Matches} = ecu_silent_payments:scan_outputs(
        ScanSK, SpendPK, [0, 1], [InPK], [Op], Unrelated
      ),
      Matches =:= []
    end
  ).

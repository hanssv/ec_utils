%%%-------------------------------------------------------------------
%%% @doc
%%% EUnit tests for BIP-352 Silent Payments (`ecu_silent_payments`).
%%% @end
%%%-------------------------------------------------------------------
-module(silent_payments_tests).

-include_lib("eunit/include/eunit.hrl").

%% ===================================================================
%% Helpers
%% ===================================================================

sk_from_int(Int) ->
  <<Int:256/big-unsigned-integer>>.

pk_from_sk(SK) ->
  ecu_secp256k1:compress(ecu_secp256k1:scalar_mul_base(SK)).

make_outpoint(TxIdHex, Vout) ->
  TxIdBE = binary:decode_hex(TxIdHex),
  TxIdLE = list_to_binary(lists:reverse(binary_to_list(TxIdBE))),
  <<TxIdLE:32/binary, Vout:32/little-unsigned-integer>>.

%% ===================================================================
%% Address Encoding / Decoding Tests
%% ===================================================================

address_roundtrip_test() ->
  ScanSK = sk_from_int(16#1111111111111111111111111111111111111111111111111111111111111111),
  SpendSK = sk_from_int(16#2222222222222222222222222222222222222222222222222222222222222222),
  ScanPK = pk_from_sk(ScanSK),
  SpendPK = pk_from_sk(SpendSK),

  {ok, MainAddr} = ecu_silent_payments:encode_address(ScanPK, SpendPK, mainnet),
  ?assertMatch(<<"sp1q", _/binary>>, MainAddr),
  {ok, #{
    version := 0,
    scan_pubkey := ScanPK,
    spend_pubkey := SpendPK,
    network := mainnet
  }} = ecu_silent_payments:decode_address(MainAddr),

  {ok, TestAddr} = ecu_silent_payments:encode_address(ScanPK, SpendPK, testnet),
  ?assertMatch(<<"tsp1q", _/binary>>, TestAddr),
  {ok, #{
    version := 0,
    scan_pubkey := ScanPK,
    spend_pubkey := SpendPK,
    network := testnet
  }} = ecu_silent_payments:decode_address(TestAddr),

  case ecu_silent_payments_nif:is_available() of
    true ->
      ?assertEqual(MainAddr, ecu_silent_payments_nif:encode_address(ScanPK, SpendPK, <<"mainnet">>)),
      ?assertEqual(TestAddr, ecu_silent_payments_nif:encode_address(ScanPK, SpendPK, <<"testnet">>)),
      ?assertEqual(
        {0, ScanPK, SpendPK, <<"mainnet">>},
        ecu_silent_payments_nif:decode_address(MainAddr)
      );
    false ->
      ok
  end.

%% ===================================================================
%% End-to-End Send / Receive / Spend Tests
%% ===================================================================

send_receive_and_spend_test() ->
  ScanSK = sk_from_int(16#0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20),
  SpendSK = sk_from_int(16#a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0),
  ScanPK = pk_from_sk(ScanSK),
  SpendPK = pk_from_sk(SpendSK),
  {ok, Addr} = ecu_silent_payments:encode_address(ScanPK, SpendPK, mainnet),

  %% Use two inputs: one non-Taproot, one Taproot (to exercise odd-y parity handling)
  InSK1 = sk_from_int(16#deadbeef00000000000000000000000000000000000000000000000000000001),
  %% Find a key with odd Y for Taproot parity coverage
  InSK2 = find_odd_y_sk(1),
  InputKeys = [{InSK1, false}, {InSK2, true}],
  InputPKs = [
    pk_from_sk(InSK1),
    %% For Taproot keypath spend, BIP-352 uses the input public key with even Y (x-only lifted)
    %% or compressed key; let's use the parity-negated key matching what appears in the input.
    begin
      {X2, _Y2} = ecu_secp256k1:scalar_mul_base(InSK2),
      ecu_secp256k1:compress({X2, even_y(X2)})
    end
  ],

  Op1 = make_outpoint(<<"f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16">>, 0),
  Op2 = make_outpoint(<<"a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d">>, 1),
  Outpoints = [Op1, Op2],

  {ok, OutMap} = ecu_silent_payments:create_outputs(InputKeys, Outpoints, [Addr]),
  [OutputXOnly] = maps:get(Addr, OutMap),

  {ok, Matches} = ecu_silent_payments:scan_outputs(
    ScanSK, SpendPK, [0], InputPKs, Outpoints, [OutputXOnly]
  ),
  ?assertMatch([#{output := OutputXOnly, label := undefined}], Matches),
  [#{tweak := Tweak}] = Matches,

  {ok, FullSpendSK} = ecu_silent_payments:derive_spend_key(SpendSK, Tweak),
  {PubXOnly, _} = ecu_secp256k1:scalar_mul_base(FullSpendSK),
  ?assertEqual(OutputXOnly, <<PubXOnly:256/big-unsigned-integer>>),

  %% Sign and verify a BIP-340 Schnorr signature using the recovered spending key
  Msg = <<"BIP-352 silent payment spend">>,
  Sig = ecu_schnorr:sign(Msg, FullSpendSK),
  ?assert(ecu_schnorr:verify(Sig, Msg, OutputXOnly)),

  case ecu_silent_payments_nif:is_available() of
    true ->
      [{Addr, [NifOutput]}] = ecu_silent_payments_nif:create_outputs(
        InputKeys, Outpoints, [Addr]
      ),
      ?assertEqual(OutputXOnly, NifOutput),
      NifScanned = ecu_silent_payments_nif:scan_outputs(
        ScanSK, SpendPK, [], InputPKs, Outpoints, [OutputXOnly], <<"mainnet">>
      ),
      ?assertEqual([{OutputXOnly, Tweak, nil}], NifScanned);
    false ->
      ok
  end.

labeled_and_multiple_outputs_test() ->
  ScanSK = sk_from_int(16#3333333333333333333333333333333333333333333333333333333333333333),
  SpendSK = sk_from_int(16#4444444444444444444444444444444444444444444444444444444444444444),
  ScanPK = pk_from_sk(ScanSK),
  SpendPK = pk_from_sk(SpendSK),

  {ok, BaseAddr} = ecu_silent_payments:encode_address(ScanPK, SpendPK, testnet),
  {ok, ChangeAddr} = ecu_silent_payments:create_labeled_address(ScanSK, SpendPK, 0, testnet),
  {ok, Label1Addr} = ecu_silent_payments:create_labeled_address(ScanSK, SpendPK, 1, testnet),

  InSK = sk_from_int(16#5555555555555555555555555555555555555555555555555555555555555555),
  InPK = pk_from_sk(InSK),
  Op = make_outpoint(<<"0000000000000000000000000000000000000000000000000000000000000001">>, 0),

  {ok, OutMap} = ecu_silent_payments:create_outputs(
    [{InSK, false}], [Op], [BaseAddr, ChangeAddr, Label1Addr]
  ),
  [OutBase] = maps:get(BaseAddr, OutMap),
  [OutChange] = maps:get(ChangeAddr, OutMap),
  [OutLabel1] = maps:get(Label1Addr, OutMap),

  %% Include an unrelated output as well
  Unrelated = maps:get(public, ecu_schnorr:sign_keypair()),
  Candidates = [Unrelated, OutLabel1, OutBase, OutChange],

  {ok, Matches} = ecu_silent_payments:scan_outputs(
    ScanSK, SpendPK, [0, 1], [InPK], [Op], Candidates
  ),
  ?assertEqual(3, length(Matches)),

  %% Every matched output must yield a valid BIP-340 spending key
  lists:foreach(
    fun(#{output := OutX, tweak := Tweak}) ->
      {ok, Key} = ecu_silent_payments:derive_spend_key(SpendSK, Tweak),
      Msg = <<"spend-", OutX/binary>>,
      Sig = ecu_schnorr:sign(Msg, Key),
      ?assert(ecu_schnorr:verify(Sig, Msg, OutX))
    end,
    Matches
  ),

  case ecu_silent_payments_nif:is_available() of
    true ->
      ?assertEqual(
        Label1Addr,
        ecu_silent_payments_nif:create_label(ScanSK, SpendPK, 1, <<"testnet">>)
      ),
      NifScanned = ecu_silent_payments_nif:scan_outputs(
        ScanSK, SpendPK, [1], [InPK], [Op], Candidates, <<"testnet">>
      ),
      ?assertEqual(3, length(NifScanned));
    false ->
      ok
  end.

%% ===================================================================
%% Negative & Adversarial Boundary Tests
%% ===================================================================

negative_address_tests_test() ->
  ScanPK = pk_from_sk(sk_from_int(1)),
  SpendPK = pk_from_sk(sk_from_int(2)),
  {ok, ValidAddr} = ecu_silent_payments:encode_address(ScanPK, SpendPK, mainnet),

  %% Wrong checksum character
  Prefix = binary:part(ValidAddr, 0, byte_size(ValidAddr) - 1),
  Suffix = flip_last_char(ValidAddr),
  BadAddr = <<Prefix/binary, Suffix/binary>>,
  ?assertMatch({error, _}, ecu_silent_payments:decode_address(BadAddr)),

  %% Mixed case
  Mixed =
    string:uppercase(binary_to_list(binary:part(ValidAddr, 0, 5))) ++
      binary_to_list(binary:part(ValidAddr, 5, byte_size(ValidAddr) - 5)),
  ?assertEqual({error, mixed_case}, ecu_silent_payments:decode_address(Mixed)),

  %% Wrong HRP (bc instead of sp/tsp)
  {ok, Conv} = ecu_bech32:convert_bits(<<ScanPK:33/binary, SpendPK:33/binary>>, 8, 5, true),
  {ok, WrongHrp} = ecu_bech32:encode(<<"bc">>, <<0:8, Conv/binary>>, bech32m),
  ?assertEqual({error, invalid_hrp}, ecu_silent_payments:decode_address(WrongHrp)),

  %% Bech32 (v0 SegWit) variant instead of Bech32m
  {ok, Bech32Addr} = ecu_bech32:encode(<<"sp">>, <<0:8, Conv/binary>>, bech32),
  ?assertEqual(
    {error, invalid_checksum_variant}, ecu_silent_payments:decode_address(Bech32Addr)
  ),

  %% Unsupported version
  {ok, V1Addr} = ecu_bech32:encode(<<"sp">>, <<1:8, Conv/binary>>, bech32m),
  ?assertEqual({error, unsupported_version}, ecu_silent_payments:decode_address(V1Addr)),

  %% Off-curve pubkey in encode_address and decode_address
  OffCurve = <<2:8, 0:256>>,
  ?assertEqual(
    {error, invalid_pubkey}, ecu_silent_payments:encode_address(OffCurve, SpendPK, mainnet)
  ),
  {ok, BadPKConv} = ecu_bech32:convert_bits(<<OffCurve:33/binary, SpendPK:33/binary>>, 8, 5, true),
  {ok, BadPKAddr} = ecu_bech32:encode(<<"sp">>, <<0:8, BadPKConv/binary>>, bech32m),
  ?assertEqual({error, invalid_pubkey}, ecu_silent_payments:decode_address(BadPKAddr)).

negative_scalar_and_input_tests_test() ->
  N = ecu_secp256k1:n(),
  ZeroSK = <<0:256>>,
  OrderSK = <<N:256/big-unsigned-integer>>,
  OobSK = <<(N + 1):256/big-unsigned-integer>>,
  ValidSK = sk_from_int(7),
  ValidPK = pk_from_sk(ValidSK),
  Op = make_outpoint(<<"0000000000000000000000000000000000000000000000000000000000000002">>, 0),

  ?assertEqual({error, invalid_scalar}, ecu_silent_payments:create_label_scalar(ZeroSK, 0)),
  ?assertEqual({error, invalid_scalar}, ecu_silent_payments:create_label_scalar(OrderSK, 0)),
  ?assertEqual({error, invalid_scalar}, ecu_silent_payments:create_label_scalar(OobSK, 0)),

  ?assertEqual({error, empty_inputs}, ecu_silent_payments:aggregate_input_private_keys([])),
  ?assertEqual({error, empty_inputs}, ecu_silent_payments:aggregate_input_pubkeys([])),
  ?assertEqual({error, empty_outpoints}, ecu_silent_payments:input_hash([], ValidPK)),
  ?assertEqual({error, invalid_outpoint}, ecu_silent_payments:input_hash([<<1, 2, 3>>], ValidPK)),

  %% Opposite keys summing to 0 / point at infinity must be rejected
  NegSK = sk_from_int(N - 7),
  ?assertEqual(
    {error, zero_sum_key},
    ecu_silent_payments:aggregate_input_private_keys([{ValidSK, false}, {NegSK, false}])
  ),
  ?assertEqual(
    {error, zero_sum_key},
    ecu_silent_payments:aggregate_input_pubkeys([ValidPK, pk_from_sk(NegSK)])
  ),

  %% Zero / out-of-range in derive_spend_key
  ?assertEqual({error, invalid_scalar}, ecu_silent_payments:derive_spend_key(ZeroSK, ValidSK)),
  ?assertEqual({error, invalid_scalar}, ecu_silent_payments:derive_spend_key(ValidSK, OrderSK)),
  ?assertEqual({error, zero_spend_key}, ecu_silent_payments:derive_spend_key(ValidSK, NegSK)),

  %% Unrelated output scan returns empty list
  {ok, Matches} = ecu_silent_payments:scan_outputs(
    ValidSK, ValidPK, [0], [ValidPK], [Op], [<<1:256>>]
  ),
  ?assertEqual([], Matches).

%% Internal test helpers

find_odd_y_sk(K) ->
  {_X, Y} = ecu_secp256k1:scalar_mul_base(K),
  case Y rem 2 of
    1 -> sk_from_int(K);
    0 -> find_odd_y_sk(K + 1)
  end.

even_y(X) ->
  {ok, {_X, Y}} = ecu_schnorr:lift_x(<<X:256/big-unsigned-integer>>),
  Y.

flip_last_char(ValidAddr) ->
  Last = binary:last(ValidAddr),
  case Last of
    $q -> <<"p">>;
    _ -> <<"q">>
  end.

%%%-------------------------------------------------------------------
%%% @doc
%%% EUnit tests for Signal PQXDH (`ecu_pqxdh`) and XEdDSA.
%%% @end
%%%-------------------------------------------------------------------
-module(pqxdh_tests).

-include_lib("eunit/include/eunit.hrl").

%% ===================================================================
%% XEdDSA Tests
%% ===================================================================

xeddsa_roundtrip_and_nif_test() ->
  {Pub, Priv} = ecu_ecdh:keypair(x25519),
  Msg = <<"PQXDH signed prekey payload">>,
  Sig = ecu_pqxdh:xeddsa_sign(Priv, Msg),
  ?assertEqual(64, byte_size(Sig)),
  ?assert(ecu_pqxdh:xeddsa_verify(Pub, Msg, Sig)),
  ?assertNot(ecu_pqxdh:xeddsa_verify(Pub, <<"tampered">>, Sig)),

  %% Flipping a bit in signature must fail
  <<B0:8, Rest/binary>> = Sig,
  BadSig = <<(B0 bxor 16#01):8, Rest/binary>>,
  ?assertNot(ecu_pqxdh:xeddsa_verify(Pub, Msg, BadSig)),

  case ecu_pqxdh_nif:is_available() of
    true ->
      %% Erlang sign -> Rust verify
      ?assert(ecu_pqxdh_nif:xeddsa_verify(Pub, Msg, Sig)),
      %% Rust sign -> Erlang verify
      RustSig = ecu_pqxdh_nif:xeddsa_sign(Priv, Msg),
      ?assert(ecu_pqxdh:xeddsa_verify(Pub, Msg, RustSig));
    false ->
      ok
  end.

%% ===================================================================
%% PQXDH Handshake Tests
%% ===================================================================

pqxdh_1024_with_opk_test() ->
  run_handshake_test(ml_kem_1024, true).

pqxdh_1024_without_opk_test() ->
  run_handshake_test(ml_kem_1024, false).

pqxdh_768_with_opk_test() ->
  run_handshake_test(ml_kem_768, true).

pqxdh_768_without_opk_test() ->
  run_handshake_test(ml_kem_768, false).

run_handshake_test(Suite, UseOPK) ->
  AliceIK = ecu_ecdh:keypair(x25519),
  BobIK = ecu_ecdh:keypair(x25519),
  BobSPK = ecu_ecdh:keypair(x25519),
  BobOPK =
    case UseOPK of
      true -> ecu_ecdh:keypair(x25519);
      false -> undefined
    end,
  {BobPQPK, BobPQSK} = ecu_ml_kem:keypair(Suite),

  {ok, Bundle} = ecu_pqxdh:create_bundle(Suite, BobIK, BobSPK, BobOPK, BobPQPK),
  ?assertEqual(ok, ecu_pqxdh:verify_bundle(Bundle)),

  {ok, #{
    shared_secret := AliceSK,
    initial_message := InitMsg,
    associated_data := AliceAD
  }} = ecu_pqxdh:initiate(AliceIK, Bundle),

  BobKeys = #{
    suite => Suite,
    ik => BobIK,
    spk => BobSPK,
    pqsk => BobPQSK,
    opk => BobOPK
  },
  {ok, #{
    shared_secret := BobSK,
    associated_data := BobAD
  }} = ecu_pqxdh:respond(BobKeys, InitMsg),

  ?assertEqual(AliceSK, BobSK),
  ?assertEqual(AliceAD, BobAD),
  ?assertEqual(32, byte_size(AliceSK)),
  ?assertEqual(64, byte_size(AliceAD)),

  case ecu_pqxdh_nif:is_available() of
    true ->
      SuiteBin = atom_to_binary(Suite, utf8),
      Info = ecu_pqxdh:default_info(Suite),
      {_AliceIKPub, AliceIKPriv} = AliceIK,
      {BobIKPub, BobIKPriv} = BobIK,
      {_BobSPKPub, BobSPKPriv} = BobSPK,
      OptOPKPriv =
        case BobOPK of
          undefined -> nil;
          {_, P} -> P
        end,
      %% Erlang Alice -> Rust Bob
      #{
        alice_ik := AIKPub,
        alice_ek := AEKPub,
        ciphertext := CT
      } = InitMsg,
      {RustBobSK, RustBobAD} = ecu_pqxdh_nif:pqxdh_respond(
        SuiteBin,
        BobIKPriv,
        BobSPKPriv,
        OptOPKPriv,
        BobPQSK,
        AIKPub,
        AEKPub,
        CT,
        Info
      ),
      ?assertEqual(AliceSK, RustBobSK),
      ?assertEqual(AliceAD, RustBobAD),

      %% Rust Alice -> Erlang Bob
      OptOPKPub =
        case BobOPK of
          undefined -> nil;
          {Pub, _} -> Pub
        end,
      #{
        spk := BSPKPub,
        spk_sig := BSPKSig,
        pqpk_sig := BPQPKSig
      } = Bundle,
      {RustAliceSK, RustAEKPub, RustCT, RustAliceAD} = ecu_pqxdh_nif:pqxdh_initiate(
        SuiteBin,
        AliceIKPriv,
        BobIKPub,
        BSPKPub,
        BSPKSig,
        BobPQPK,
        BPQPKSig,
        OptOPKPub,
        Info
      ),
      {ok, #{shared_secret := ErlBobSK, associated_data := ErlBobAD}} = ecu_pqxdh:respond(
        BobKeys,
        #{
          suite => Suite,
          alice_ik => AIKPub,
          alice_ek => RustAEKPub,
          ciphertext => RustCT,
          used_opk => UseOPK
        }
      ),
      ?assertEqual(RustAliceSK, ErlBobSK),
      ?assertEqual(RustAliceAD, ErlBobAD);
    false ->
      ok
  end.

%% ===================================================================
%% Negative & Adversarial Boundary Tests
%% ===================================================================

negative_bundle_and_handshake_test() ->
  AliceIK = ecu_ecdh:keypair(x25519),
  BobIK = ecu_ecdh:keypair(x25519),
  BobSPK = ecu_ecdh:keypair(x25519),
  {BobPQPK, BobPQSK} = ecu_ml_kem:keypair(ml_kem_1024),
  {ok, Bundle} = ecu_pqxdh:create_bundle(ml_kem_1024, BobIK, BobSPK, BobPQPK),

  %% Tampered SPK signature
  #{spk_sig := SPKSig, pqpk_sig := PQPKSig} = Bundle,
  <<S0:8, SRest/binary>> = SPKSig,
  BadSPKBundle = Bundle#{spk_sig := <<(S0 bxor 1):8, SRest/binary>>},
  ?assertEqual({error, invalid_spk_signature}, ecu_pqxdh:verify_bundle(BadSPKBundle)),
  ?assertEqual({error, invalid_spk_signature}, ecu_pqxdh:initiate(AliceIK, BadSPKBundle)),

  %% Tampered PQPK signature
  <<P0:8, PRest/binary>> = PQPKSig,
  BadPQPKBundle = Bundle#{pqpk_sig := <<(P0 bxor 1):8, PRest/binary>>},
  ?assertEqual({error, invalid_pqpk_signature}, ecu_pqxdh:verify_bundle(BadPQPKBundle)),
  ?assertEqual({error, invalid_pqpk_signature}, ecu_pqxdh:initiate(AliceIK, BadPQPKBundle)),

  %% Tampered ML-KEM ciphertext -> implicit rejection yields different shared secret
  {ok, #{shared_secret := AliceSK, initial_message := InitMsg}} = ecu_pqxdh:initiate(
    AliceIK, Bundle
  ),
  #{ciphertext := CT} = InitMsg,
  <<C0:8, CRest/binary>> = CT,
  TamperedMsg = InitMsg#{ciphertext := <<(C0 bxor 16#80):8, CRest/binary>>},
  BobKeys = #{
    suite => ml_kem_1024,
    ik => BobIK,
    spk => BobSPK,
    pqsk => BobPQSK,
    opk => undefined
  },
  {ok, #{shared_secret := BobTamperedSK}} = ecu_pqxdh:respond(BobKeys, TamperedMsg),
  ?assertNotEqual(AliceSK, BobTamperedSK),

  %% Missing OPK when used_opk = true
  ?assertEqual(
    {error, missing_opk},
    ecu_pqxdh:respond(BobKeys, InitMsg#{used_opk := true})
  ),

  %% Low-order X25519 keys (0 and 1 in LE) must be rejected
  LowOrder1 = <<1:8, 0:248>>,
  ?assertEqual(
    {error, non_contributory_dh},
    ecu_pqxdh:respond(BobKeys, InitMsg#{alice_ek := LowOrder1})
  ),
  ?assertEqual(
    {error, invalid_pubkey},
    ecu_pqxdh:verify_bundle(Bundle#{ik := <<0:256>>})
  ),
  ?assertNot(ecu_pqxdh:xeddsa_verify(<<0:256>>, <<"msg">>, SPKSig)),
  ?assertNot(ecu_pqxdh:xeddsa_verify(LowOrder1, <<"msg">>, SPKSig)).

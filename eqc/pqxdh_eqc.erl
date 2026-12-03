%%%-------------------------------------------------------------------
%%% @doc
%%% QuickCheck properties for Signal PQXDH (`ecu_pqxdh`) and XEdDSA.
%%%
%%% Includes differential checks against `ecu_pqxdh_nif` (Rust `xeddsa`,
%%% `x25519-dalek`, `ml-kem`, `hkdf`) as well as adversarial/negative properties
%%% for tampered signatures, tampered ciphertexts, and low-order Curve25519 keys.
%%% @end
%%%-------------------------------------------------------------------
-module(pqxdh_eqc).

-include_lib("eqc/include/eqc.hrl").

-compile([export_all, nowarn_export_all]).

%% ===================================================================
%% Generators
%% ===================================================================

gen_suite() ->
  oneof([ml_kem_1024, ml_kem_768]).

gen_x25519_keypair() ->
  ?LET(Seed, binary(32), ecu_ecdh:keypair_from_seed(x25519, Seed)).

gen_ml_kem_keypair(Suite) ->
  ?LET({D, Z}, {binary(32), binary(32)}, ecu_ml_kem:keypair_from_seed(Suite, D, Z)).

gen_low_order_x25519() ->
  P = ecu_ed25519:p(),
  oneof([
    <<0:256>>,
    <<1:256/little-unsigned-integer>>,
    <<325606250916557431795983626356110631294008115727848805560023387167927233504:256/little>>,
    <<39382357235489614581723060781553021112529911719440698176882885853963445705823:256/little>>,
    <<(P - 1):256/little-unsigned-integer>>,
    <<P:256/little-unsigned-integer>>,
    <<(P + 1):256/little-unsigned-integer>>
  ]).

flip_byte_at(Bin, Idx) ->
  Pos = Idx rem byte_size(Bin),
  <<Pre:Pos/binary, B:8, Post/binary>> = Bin,
  <<Pre/binary, (B bxor 16#55):8, Post/binary>>.

%% ===================================================================
%% Properties
%% ===================================================================

prop_xeddsa_roundtrip_and_nif() ->
  ?FORALL(
    {{Pub, Priv}, Msg, Z},
    {gen_x25519_keypair(), binary(), binary(64)},
    begin
      Sig = ecu_pqxdh:xeddsa_sign(Priv, Msg, Z),
      ErlOk =
        ecu_pqxdh:xeddsa_verify(Pub, Msg, Sig) andalso
          not ecu_pqxdh:xeddsa_verify(Pub, <<Msg/binary, 0>>, Sig),
      NifOk =
        case ecu_pqxdh_nif:is_available() of
          true ->
            RustVerifies = ecu_pqxdh_nif:xeddsa_verify(Pub, Msg, Sig),
            RustSig = ecu_pqxdh_nif:xeddsa_sign(Priv, Msg),
            ErlVerifiesRust = ecu_pqxdh:xeddsa_verify(Pub, Msg, RustSig),
            RustVerifies andalso ErlVerifiesRust;
          false ->
            true
        end,
      ErlOk andalso NifOk
    end
  ).

prop_pqxdh_handshake_and_nif() ->
  ?FORALL(
    {Suite, UseOPK},
    {gen_suite(), bool()},
    ?FORALL(
      {AliceIK, BobIK, BobSPK, BobOPKSeed, BobKEM},
      {
        gen_x25519_keypair(),
        gen_x25519_keypair(),
        gen_x25519_keypair(),
        binary(32),
        gen_ml_kem_keypair(Suite)
      },
      begin
        BobOPK =
          case UseOPK of
            true -> ecu_ecdh:keypair_from_seed(x25519, BobOPKSeed);
            false -> undefined
          end,
        {BobPQPK, BobPQSK} = BobKEM,
        {ok, Bundle} = ecu_pqxdh:create_bundle(Suite, BobIK, BobSPK, BobOPK, BobPQPK),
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

        ErlOk = AliceSK =:= BobSK andalso AliceAD =:= BobAD,
        NifOk =
          case ecu_pqxdh_nif:is_available() of
            true ->
              SuiteBin = atom_to_binary(Suite, utf8),
              Info = ecu_pqxdh:default_info(Suite),
              {_, AliceIKPriv} = AliceIK,
              {BobIKPub, BobIKPriv} = BobIK,
              {_, BobSPKPriv} = BobSPK,
              OptOPKPriv =
                case BobOPK of
                  undefined -> nil;
                  {_, P} -> P
                end,
              #{alice_ik := AIKPub, alice_ek := AEKPub, ciphertext := CT} = InitMsg,
              {RustBobSK, RustBobAD} = ecu_pqxdh_nif:pqxdh_respond(
                SuiteBin, BobIKPriv, BobSPKPriv, OptOPKPriv, BobPQSK, AIKPub, AEKPub, CT, Info
              ),
              OptOPKPub =
                case BobOPK of
                  undefined -> nil;
                  {Pub, _} -> Pub
                end,
              #{spk := BSPKPub, spk_sig := BSPKSig, pqpk_sig := BPQPKSig} = Bundle,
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
              RustBobSK =:= AliceSK andalso
                RustBobAD =:= AliceAD andalso
                RustAliceSK =:= ErlBobSK andalso
                RustAliceAD =:= ErlBobAD;
            false ->
              true
          end,
        ErlOk andalso NifOk
      end
    )
  ).

prop_reject_tampered_bundle_signatures() ->
  ?FORALL(
    {AliceIK, BobIK, BobSPK, BobKEM, Field, ByteIdx},
    {
      gen_x25519_keypair(),
      gen_x25519_keypair(),
      gen_x25519_keypair(),
      gen_ml_kem_keypair(ml_kem_768),
      oneof([spk_sig, pqpk_sig, spk]),
      choose(0, 63)
    },
    begin
      {BobPQPK, _BobPQSK} = BobKEM,
      {ok, Bundle} = ecu_pqxdh:create_bundle(ml_kem_768, BobIK, BobSPK, BobPQPK),
      Orig = maps:get(Field, Bundle),
      BadBundle = Bundle#{Field := flip_byte_at(Orig, ByteIdx)},
      case {ecu_pqxdh:verify_bundle(BadBundle), ecu_pqxdh:initiate(AliceIK, BadBundle)} of
        {{error, _}, {error, _}} -> true;
        _ -> false
      end
    end
  ).

prop_tampered_ciphertext_diverges() ->
  ?FORALL(
    {AliceIK, BobIK, BobSPK, BobKEM, ByteIdx},
    {
      gen_x25519_keypair(),
      gen_x25519_keypair(),
      gen_x25519_keypair(),
      gen_ml_kem_keypair(ml_kem_768),
      choose(0, 1087)
    },
    begin
      {BobPQPK, BobPQSK} = BobKEM,
      {ok, Bundle} = ecu_pqxdh:create_bundle(ml_kem_768, BobIK, BobSPK, BobPQPK),
      {ok, #{shared_secret := AliceSK, initial_message := InitMsg}} = ecu_pqxdh:initiate(
        AliceIK, Bundle
      ),
      CT = maps:get(ciphertext, InitMsg),
      TamperedMsg = InitMsg#{ciphertext := flip_byte_at(CT, ByteIdx)},
      BobKeys = #{
        suite => ml_kem_768,
        ik => BobIK,
        spk => BobSPK,
        pqsk => BobPQSK,
        opk => undefined
      },
      {ok, #{shared_secret := BobSK}} = ecu_pqxdh:respond(BobKeys, TamperedMsg),
      AliceSK =/= BobSK
    end
  ).

prop_reject_low_order_x25519() ->
  ?FORALL(
    {AliceIK, BobIK, BobSPK, BobKEM, BadPub, Target},
    {
      gen_x25519_keypair(),
      gen_x25519_keypair(),
      gen_x25519_keypair(),
      gen_ml_kem_keypair(ml_kem_768),
      gen_low_order_x25519(),
      oneof([bundle_ik, respond_ek])
    },
    begin
      {BobPQPK, BobPQSK} = BobKEM,
      {ok, Bundle} = ecu_pqxdh:create_bundle(ml_kem_768, BobIK, BobSPK, BobPQPK),
      case Target of
        bundle_ik ->
          BadBundle = Bundle#{ik := BadPub},
          case ecu_pqxdh:initiate(AliceIK, BadBundle) of
            {error, _} -> true;
            _ -> false
          end;
        respond_ek ->
          {ok, #{initial_message := InitMsg}} = ecu_pqxdh:initiate(AliceIK, Bundle),
          BobKeys = #{
            suite => ml_kem_768,
            ik => BobIK,
            spk => BobSPK,
            pqsk => BobPQSK,
            opk => undefined
          },
          case ecu_pqxdh:respond(BobKeys, InitMsg#{alice_ek := BadPub}) of
            {error, non_contributory_dh} -> true;
            _ -> false
          end
      end
    end
  ).

%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang Post-Quantum Extended Diffie-Hellman (PQXDH) handshake.
%%%
%%% Implements Signal's PQXDH asynchronous authenticated key agreement protocol
%%% combining Curve25519 (X25519 + XEdDSA signatures), ML-KEM (FIPS 203,
%%% `ml_kem_1024' or `ml_kem_768'), and HKDF-SHA512.
%%%
%%% Reference:
%%%   Signal PQXDH Specification: https://signal.org/docs/specifications/pqxdh/
%%%   Signal XEdDSA Specification: https://signal.org/docs/specifications/xeddsa/
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_pqxdh).

-typing([eqwalizer]).

-export([
  xeddsa_sign/2,
  xeddsa_sign/3,
  xeddsa_verify/3,
  create_bundle/4,
  create_bundle/5,
  verify_bundle/1,
  initiate/2,
  initiate/3,
  respond/2,
  respond/3,
  default_info/1
]).

-type kem_suite() :: ml_kem_1024 | ml_kem_768.
-type key32() :: <<_:256>>.
-type sig64() :: <<_:512>>.
-type x25519_keypair() :: {key32(), key32()}.
-type bundle() :: #{
  suite := kem_suite(),
  ik := key32(),
  spk := key32(),
  spk_sig := sig64(),
  pqpk := binary(),
  pqpk_sig := sig64(),
  opk := key32() | undefined
}.
-type initial_message() :: #{
  suite := kem_suite(),
  alice_ik := key32(),
  alice_ek := key32(),
  ciphertext := binary(),
  used_opk := boolean()
}.
-type bob_keys() :: #{
  suite := kem_suite(),
  ik := x25519_keypair(),
  spk := x25519_keypair(),
  pqsk := binary(),
  opk := x25519_keypair() | undefined
}.
-type opts() :: #{
  info => binary()
}.

-export_type([
  kem_suite/0,
  key32/0,
  sig64/0,
  x25519_keypair/0,
  bundle/0,
  initial_message/0,
  bob_keys/0,
  opts/0
]).

-define(F_PREFIX,
  <<16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF,
    16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF,
    16#FF, 16#FF, 16#FF, 16#FF>>
).
-define(HASH1_PADDING,
  <<16#FE, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF,
    16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF, 16#FF,
    16#FF, 16#FF, 16#FF, 16#FF>>
).

%% ===================================================================
%% XEdDSA (Curve25519)
%% ===================================================================

%% @doc Signs a message using a 32-byte X25519 private key via XEdDSA.
-spec xeddsa_sign(key32(), binary()) -> sig64().
xeddsa_sign(PrivKey, Msg) when is_binary(PrivKey), byte_size(PrivKey) =:= 32, is_binary(Msg) ->
  Z = ecu_compat:strong_rand_bytes(64),
  xeddsa_sign(PrivKey, Msg, Z).

%% @doc Deterministic XEdDSA signature given 64 bytes of random padding Z.
-spec xeddsa_sign(key32(), binary(), <<_:512>>) -> sig64().
xeddsa_sign(PrivKey, Msg, Z) when
  is_binary(PrivKey),
  byte_size(PrivKey) =:= 32,
  is_binary(Msg),
  is_binary(Z),
  byte_size(Z) =:= 64
->
  L = ecu_ed25519:n(),
  Clamped = ecu_ecdh:clamp(x25519, PrivKey),
  K0 = binary:decode_unsigned(Clamped, little) rem L,
  APt = ecu_ed25519:scalar_mul_base_noclamp(K0),
  AComp = ecu_ed25519:compress(APt),
  SignBit = (binary:at(AComp, 31) bsr 7) band 1,
  {AInt, ABytes} =
    case SignBit of
      0 ->
        {K0, AComp};
      1 ->
        NegA = (L - K0) rem L,
        {NegA, ecu_ed25519:compress(ecu_ed25519:p_neg(APt))}
    end,
  ALe = <<AInt:256/little-unsigned-integer>>,
  RHash = ecu_compat:hash(
    sha512, <<?HASH1_PADDING/binary, ALe:32/binary, Msg/binary, Z:64/binary>>
  ),
  RInt = binary:decode_unsigned(RHash, little) rem L,
  RPt = ecu_ed25519:scalar_mul_base_noclamp(RInt),
  RBytes = ecu_ed25519:compress(RPt),
  HHash = ecu_compat:hash(sha512, <<RBytes:32/binary, ABytes:32/binary, Msg/binary>>),
  HInt = binary:decode_unsigned(HHash, little) rem L,
  SInt = (RInt + HInt * AInt) rem L,
  <<RBytes:32/binary, SInt:256/little-unsigned-integer>>.

%% @doc Verifies an XEdDSA signature against a 32-byte X25519 public key.
-spec xeddsa_verify(key32(), binary(), sig64()) -> boolean().
xeddsa_verify(PubKey, Msg, Sig) when
  is_binary(PubKey),
  byte_size(PubKey) =:= 32,
  is_binary(Msg),
  is_binary(Sig),
  byte_size(Sig) =:= 64
->
  try
    P = ecu_ed25519:p(),
    UMasked = binary:decode_unsigned(PubKey, little) band ((1 bsl 255) - 1),
    U = UMasked rem P,
    case U =:= 0 orelse U =:= P - 1 of
      true ->
        false;
      false ->
        Y = ecu_ed25519:f_div((U - 1 + P) rem P, (U + 1) rem P),
        EdPub = <<Y:256/little-unsigned-integer>>,
        case is_valid_ed25519_pubkey(EdPub) of
          true -> ecu_eddsa:sign_verify_detached(Sig, Msg, EdPub);
          false -> false
        end
    end
  catch
    _:_ -> false
  end;
xeddsa_verify(_, _, _) ->
  false.

%% ===================================================================
%% Prekey Bundle Construction & Verification
%% ===================================================================

%% @doc Builds a signed PQXDH prekey bundle without a one-time prekey.
-spec create_bundle(kem_suite(), x25519_keypair(), x25519_keypair(), binary()) ->
  {ok, bundle()} | {error, atom()}.
create_bundle(Suite, IK, SPK, PQPK) ->
  create_bundle(Suite, IK, SPK, undefined, PQPK).

%% @doc Builds a signed PQXDH prekey bundle with an optional one-time prekey.
-spec create_bundle(
  kem_suite(),
  x25519_keypair(),
  x25519_keypair(),
  x25519_keypair() | undefined,
  binary()
) -> {ok, bundle()} | {error, atom()}.
create_bundle(Suite, {IKPub, IKPriv}, {SPKPub, _SPKPriv}, OptOPK, PQPK) ->
  case {validate_suite(Suite), validate_pqpk(Suite, PQPK)} of
    {ok, ok} when
      is_binary(IKPub),
      byte_size(IKPub) =:= 32,
      is_binary(IKPriv),
      byte_size(IKPriv) =:= 32,
      is_binary(SPKPub),
      byte_size(SPKPub) =:= 32
    ->
      OPKPub =
        case OptOPK of
          undefined -> undefined;
          {P, _S} when is_binary(P), byte_size(P) =:= 32 -> P;
          _ -> invalid
        end,
      case OPKPub of
        invalid ->
          {error, invalid_opk};
        _ ->
          SPKSig = xeddsa_sign(IKPriv, SPKPub),
          PQPKSig = xeddsa_sign(IKPriv, PQPK),
          {ok, #{
            suite => Suite,
            ik => IKPub,
            spk => SPKPub,
            spk_sig => SPKSig,
            pqpk => PQPK,
            pqpk_sig => PQPKSig,
            opk => OPKPub
          }}
      end;
    {{error, Reason}, _} ->
      {error, Reason};
    {_, {error, Reason}} ->
      {error, Reason};
    _ ->
      {error, invalid_argument}
  end.

%% @doc Verifies both XEdDSA prekey signatures and key formats in a PQXDH bundle.
-spec verify_bundle(bundle()) -> ok | {error, atom()}.
verify_bundle(#{
  suite := Suite,
  ik := IKPub,
  spk := SPKPub,
  spk_sig := SPKSig,
  pqpk := PQPK,
  pqpk_sig := PQPKSig,
  opk := OptOPK
}) ->
  case
    {
      validate_suite(Suite),
      validate_x25519_pubkey(IKPub),
      validate_x25519_pubkey(SPKPub),
      validate_pqpk(Suite, PQPK),
      validate_opt_x25519_pubkey(OptOPK)
    }
  of
    {ok, ok, ok, ok, ok} ->
      case xeddsa_verify(IKPub, SPKPub, SPKSig) of
        false ->
          {error, invalid_spk_signature};
        true ->
          case xeddsa_verify(IKPub, PQPK, PQPKSig) of
            false -> {error, invalid_pqpk_signature};
            true -> ok
          end
      end;
    {{error, Reason}, _, _, _, _} ->
      {error, Reason};
    {_, {error, Reason}, _, _, _} ->
      {error, Reason};
    {_, _, {error, Reason}, _, _} ->
      {error, Reason};
    {_, _, _, {error, Reason}, _} ->
      {error, Reason};
    {_, _, _, _, {error, Reason}} ->
      {error, Reason}
  end;
verify_bundle(_) ->
  {error, invalid_bundle}.

%% ===================================================================
%% PQXDH Handshake
%% ===================================================================

%% @doc Returns the default HKDF info binary for a given PQXDH KEM suite.
-spec default_info(kem_suite()) -> binary().
default_info(ml_kem_1024) ->
  <<"MyProtocol_CURVE25519_SHA-512_CRYSTALS-KYBER-1024">>;
default_info(ml_kem_768) ->
  <<"MyProtocol_CURVE25519_SHA-512_ML-KEM-768">>.

%% @doc Initiates a PQXDH handshake (Alice) against Bob's prekey bundle.
-spec initiate(x25519_keypair(), bundle()) ->
  {ok, #{
    shared_secret := key32(),
    initial_message := initial_message(),
    associated_data := <<_:512>>
  }}
  | {error, atom()}.
initiate(AliceIK, Bundle) ->
  initiate(AliceIK, Bundle, #{}).

%% @doc Initiates a PQXDH handshake with custom options (e.g. `info`).
-spec initiate(x25519_keypair(), bundle(), opts()) ->
  {ok, #{
    shared_secret := key32(),
    initial_message := initial_message(),
    associated_data := <<_:512>>
  }}
  | {error, atom()}.
initiate({AliceIKPub, AliceIKPriv}, Bundle, Opts) when
  is_binary(AliceIKPub),
  byte_size(AliceIKPub) =:= 32,
  is_binary(AliceIKPriv),
  byte_size(AliceIKPriv) =:= 32,
  is_map(Opts)
->
  case verify_bundle(Bundle) of
    ok ->
      #{
        suite := Suite,
        ik := BobIKPub,
        spk := BobSPKPub,
        pqpk := BobPQPK,
        opk := OptBobOPK
      } = Bundle,
      {AliceEKPub, AliceEKPriv} = ecu_ecdh:keypair(x25519),
      case
        {
          contributory_dh(BobSPKPub, AliceIKPriv),
          contributory_dh(BobIKPub, AliceEKPriv),
          contributory_dh(BobSPKPub, AliceEKPriv),
          maybe_dh(OptBobOPK, AliceEKPriv)
        }
      of
        {{ok, DH1}, {ok, DH2}, {ok, DH3}, {ok, OptDH4}} ->
          try ecu_ml_kem:encaps(BobPQPK) of
            {KemSS, CT} ->
              Info = maps:get(info, Opts, default_info(Suite)),
              SK = derive_sk(DH1, DH2, DH3, OptDH4, KemSS, Info),
              AD = <<AliceIKPub:32/binary, BobIKPub:32/binary>>,
              {ok, #{
                shared_secret => SK,
                initial_message => #{
                  suite => Suite,
                  alice_ik => AliceIKPub,
                  alice_ek => AliceEKPub,
                  ciphertext => CT,
                  used_opk => OptBobOPK =/= undefined
                },
                associated_data => AD
              }}
          catch
            _:_ -> {error, invalid_pqpk}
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
    {error, Reason} ->
      {error, Reason}
  end;
initiate(_, _, _) ->
  {error, invalid_argument}.

%% @doc Completes a PQXDH handshake (Bob) from Alice's initial message.
-spec respond(bob_keys(), initial_message()) ->
  {ok, #{
    shared_secret := key32(),
    associated_data := <<_:512>>
  }}
  | {error, atom()}.
respond(BobKeys, InitMsg) ->
  respond(BobKeys, InitMsg, #{}).

%% @doc Completes a PQXDH handshake (Bob) with custom options (e.g. `info`).
-spec respond(bob_keys(), initial_message(), opts()) ->
  {ok, #{
    shared_secret := key32(),
    associated_data := <<_:512>>
  }}
  | {error, atom()}.
respond(
  #{
    suite := Suite,
    ik := {BobIKPub, BobIKPriv},
    spk := {_BobSPKPub, BobSPKPriv},
    pqsk := BobPQSK,
    opk := OptBobOPK
  },
  #{
    suite := Suite,
    alice_ik := AliceIKPub,
    alice_ek := AliceEKPub,
    ciphertext := CT,
    used_opk := UsedOPK
  },
  Opts
) when
  is_binary(BobIKPub),
  byte_size(BobIKPub) =:= 32,
  is_binary(BobIKPriv),
  byte_size(BobIKPriv) =:= 32,
  is_binary(BobSPKPriv),
  byte_size(BobSPKPriv) =:= 32,
  is_binary(AliceIKPub),
  byte_size(AliceIKPub) =:= 32,
  is_binary(AliceEKPub),
  byte_size(AliceEKPub) =:= 32,
  is_binary(CT),
  is_boolean(UsedOPK),
  is_map(Opts)
->
  case {validate_suite(Suite), validate_ct(Suite, CT), match_opk(UsedOPK, OptBobOPK)} of
    {ok, ok, {ok, OptBobOPKPriv}} ->
      case
        {
          contributory_dh(AliceIKPub, BobSPKPriv),
          contributory_dh(AliceEKPub, BobIKPriv),
          contributory_dh(AliceEKPub, BobSPKPriv),
          maybe_dh_priv(AliceEKPub, OptBobOPKPriv)
        }
      of
        {{ok, DH1}, {ok, DH2}, {ok, DH3}, {ok, OptDH4}} ->
          try ecu_ml_kem:decaps(BobPQSK, CT) of
            KemSS when is_binary(KemSS), byte_size(KemSS) =:= 32 ->
              Info = maps:get(info, Opts, default_info(Suite)),
              SK = derive_sk(DH1, DH2, DH3, OptDH4, KemSS, Info),
              AD = <<AliceIKPub:32/binary, BobIKPub:32/binary>>,
              {ok, #{
                shared_secret => SK,
                associated_data => AD
              }};
            _ ->
              {error, decaps_failed}
          catch
            _:_ -> {error, decaps_failed}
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
    {{error, Reason}, _, _} ->
      {error, Reason};
    {_, {error, Reason}, _} ->
      {error, Reason};
    {_, _, {error, Reason}} ->
      {error, Reason}
  end;
respond(_, _, _) ->
  {error, invalid_argument}.

%% ===================================================================
%% Internal Helpers
%% ===================================================================

-spec derive_sk(key32(), key32(), key32(), key32() | undefined, key32(), binary()) -> key32().
derive_sk(DH1, DH2, DH3, OptDH4, KemSS, Info) ->
  DH4Bin =
    case OptDH4 of
      undefined -> <<>>;
      D4 -> D4
    end,
  IKM =
    <<?F_PREFIX/binary, DH1:32/binary, DH2:32/binary, DH3:32/binary, DH4Bin/binary, KemSS:32/binary>>,
  Salt = <<0:512>>,
  <<SK:32/binary>> = ecu_hkdf:hkdf(sha512, IKM, Salt, Info, 32),
  SK.

-spec contributory_dh(key32(), key32()) -> {ok, key32()} | {error, atom()}.
contributory_dh(Pub, Priv) ->
  try ecu_ecdh:compute_key(x25519, Pub, Priv) of
    <<0:256>> -> {error, non_contributory_dh};
    <<Shared:32/binary>> -> {ok, Shared};
    _ -> {error, dh_failed}
  catch
    _:_ -> {error, non_contributory_dh}
  end.

-spec maybe_dh(key32() | undefined, key32()) -> {ok, key32() | undefined} | {error, atom()}.
maybe_dh(undefined, _Priv) ->
  {ok, undefined};
maybe_dh(Pub, Priv) ->
  contributory_dh(Pub, Priv).

-spec maybe_dh_priv(key32(), key32() | undefined) -> {ok, key32() | undefined} | {error, atom()}.
maybe_dh_priv(_Pub, undefined) ->
  {ok, undefined};
maybe_dh_priv(Pub, Priv) ->
  contributory_dh(Pub, Priv).

-spec match_opk(boolean(), x25519_keypair() | undefined) ->
  {ok, key32() | undefined} | {error, atom()}.
match_opk(false, _) ->
  {ok, undefined};
match_opk(true, {_Pub, Priv}) when is_binary(Priv), byte_size(Priv) =:= 32 ->
  {ok, Priv};
match_opk(true, _) ->
  {error, missing_opk}.

-spec validate_suite(kem_suite()) -> ok | {error, atom()}.
validate_suite(ml_kem_1024) -> ok;
validate_suite(ml_kem_768) -> ok;
validate_suite(_) -> {error, unsupported_suite}.

-spec validate_pqpk(kem_suite(), binary()) -> ok | {error, atom()}.
validate_pqpk(ml_kem_1024, Bin) when is_binary(Bin), byte_size(Bin) =:= 1568 ->
  ok;
validate_pqpk(ml_kem_768, Bin) when is_binary(Bin), byte_size(Bin) =:= 1184 ->
  ok;
validate_pqpk(_, _) ->
  {error, invalid_pqpk}.

-spec validate_ct(kem_suite(), binary()) -> ok | {error, atom()}.
validate_ct(ml_kem_1024, Bin) when is_binary(Bin), byte_size(Bin) =:= 1568 ->
  ok;
validate_ct(ml_kem_768, Bin) when is_binary(Bin), byte_size(Bin) =:= 1088 ->
  ok;
validate_ct(_, _) ->
  {error, invalid_ciphertext}.

-spec validate_x25519_pubkey(binary()) -> ok | {error, atom()}.
validate_x25519_pubkey(Bin) when is_binary(Bin), byte_size(Bin) =:= 32 ->
  case Bin of
    <<0:256>> -> {error, invalid_pubkey};
    _ -> ok
  end;
validate_x25519_pubkey(_) ->
  {error, invalid_pubkey}.

-spec validate_opt_x25519_pubkey(key32() | undefined) -> ok | {error, atom()}.
validate_opt_x25519_pubkey(undefined) -> ok;
validate_opt_x25519_pubkey(Bin) -> validate_x25519_pubkey(Bin).

-spec is_valid_ed25519_pubkey(key32()) -> boolean().
is_valid_ed25519_pubkey(EdPub) ->
  try ecu_ed25519:decompress(EdPub) of
    Pt ->
      ecu_ed25519:on_curve(Pt) andalso not ecu_ed25519:pt_eq(Pt, {0, 1, 1, 0})
  catch
    _:_ -> false
  end.

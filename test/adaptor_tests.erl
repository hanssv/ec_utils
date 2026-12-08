%%%-------------------------------------------------------------------
%%% @doc
%%% EUnit tests for BIP-340 Schnorr Adaptor Signatures (`ecu_adaptor`).
%%% @end
%%%-------------------------------------------------------------------
-module(adaptor_tests).

-include_lib("eunit/include/eunit.hrl").

%% ===================================================================
%% Lifecycle & Bidirectional Rust NIF Cross-Checks
%% ===================================================================

adaptor_lifecycle_and_nif_test() ->
  %% Test multiple deterministic keys to cover even/odd Y parities and needs_negation
  Cases = [
    {<<1:256>>, <<7:256>>, <<"atomic swap tx 1">>},
    {<<2:256>>, <<11:256>>, <<"atomic swap tx 2">>},
    {<<3:256>>, <<19:256>>, <<"atomic swap tx 3">>},
    {<<4:256>>, <<23:256>>, <<"atomic swap tx 4">>}
  ],
  lists:foreach(
    fun({SK, YSec, Msg}) ->
      #{public := PKXOnly} = ecu_schnorr:sign_keypair_from_secret(SK),
      {ok, EncPK} = ecu_adaptor:encryption_key(YSec),
      {ok, PreSig} = ecu_adaptor:pre_sign(SK, EncPK, Msg),

      %% 65-byte serialization roundtrip
      Encoded = ecu_adaptor:encode_pre_sig(PreSig),
      ?assertEqual(65, byte_size(Encoded)),
      ?assertEqual({ok, PreSig}, ecu_adaptor:decode_pre_sig(Encoded)),

      %% Verify pre-signature without knowing YSec
      ?assert(ecu_adaptor:pre_verify(PKXOnly, EncPK, Msg, PreSig)),

      %% Complete into a standard BIP-340 Schnorr signature and verify
      {ok, Sig} = ecu_adaptor:adapt(YSec, PreSig),
      ?assert(ecu_schnorr:verify(Sig, Msg, PKXOnly)),

      %% Extract witness scalar YSec from (PreSig, Sig)
      ?assertEqual({ok, YSec}, ecu_adaptor:extract(EncPK, PreSig, Sig)),

      case ecu_adaptor_nif:is_available() of
        true ->
          #{r := R, s_hat := SHat, needs_negation := Neg} = PreSig,
          %% Erlang pre_sign -> Rust pre_verify -> Rust adapt -> Erlang extract
          ?assert(ecu_adaptor_nif:pre_verify(PKXOnly, EncPK, Msg, R, SHat, Neg)),
          RustSig = ecu_adaptor_nif:adapt(YSec, R, SHat, Neg),
          ?assertEqual(Sig, RustSig),
          ?assertEqual({ok, YSec}, ecu_adaptor:extract(EncPK, PreSig, RustSig)),

          %% Rust pre_sign -> Erlang pre_verify -> Erlang adapt -> Rust extract
          {RustR, RustSHat, RustNeg} = ecu_adaptor_nif:pre_sign(SK, EncPK, Msg),
          RustPreSig = #{r => RustR, s_hat => RustSHat, needs_negation => RustNeg},
          ?assert(ecu_adaptor:pre_verify(PKXOnly, EncPK, Msg, RustPreSig)),
          {ok, ErlSigFromRust} = ecu_adaptor:adapt(YSec, RustPreSig),
          ?assert(ecu_schnorr:verify(ErlSigFromRust, Msg, PKXOnly)),
          ?assertEqual(
            YSec,
            ecu_adaptor_nif:extract(EncPK, RustR, RustSHat, RustNeg, ErlSigFromRust)
          );
        false ->
          ok
      end
    end,
    Cases
  ).

%% ===================================================================
%% Negative & Adversarial Boundary Tests
%% ===================================================================

negative_boundary_test() ->
  N = ecu_secp256k1:n(),
  Zero = <<0:256>>,
  Order = <<N:256/big-unsigned-integer>>,
  Oob = <<(N + 1):256/big-unsigned-integer>>,
  ValidSK = <<5:256>>,
  ValidY = <<9:256>>,
  #{public := PKXOnly} = ecu_schnorr:sign_keypair_from_secret(ValidSK),
  {ok, EncPK} = ecu_adaptor:encryption_key(ValidY),
  Msg = <<"adaptor negative test">>,
  {ok, PreSig} = ecu_adaptor:pre_sign(ValidSK, EncPK, Msg),
  {ok, Sig} = ecu_adaptor:adapt(ValidY, PreSig),

  %% Invalid scalars
  ?assertEqual({error, invalid_scalar}, ecu_adaptor:encryption_key(Zero)),
  ?assertEqual({error, invalid_scalar}, ecu_adaptor:encryption_key(Order)),
  ?assertEqual({error, invalid_scalar}, ecu_adaptor:encryption_key(Oob)),
  ?assertEqual({error, invalid_argument}, ecu_adaptor:pre_sign(Zero, EncPK, Msg, <<1:256>>)),
  ?assertEqual({error, invalid_argument}, ecu_adaptor:pre_sign(Order, EncPK, Msg, <<1:256>>)),
  ?assertEqual({error, invalid_argument}, ecu_adaptor:adapt(Zero, PreSig)),
  ?assertEqual({error, invalid_argument}, ecu_adaptor:adapt(Order, PreSig)),

  %% Off-curve / invalid-prefix encryption points
  OffCurve = <<2:8, 0:256>>,
  BadPrefix = <<4:8, 1:256>>,
  ?assertEqual({error, invalid_pubkey}, ecu_adaptor:pre_sign(ValidSK, OffCurve, Msg, <<1:256>>)),
  ?assertEqual({error, invalid_pubkey}, ecu_adaptor:pre_sign(ValidSK, BadPrefix, Msg, <<1:256>>)),
  ?assertNot(ecu_adaptor:pre_verify(PKXOnly, OffCurve, Msg, PreSig)),
  ?assertEqual({error, invalid_pubkey}, ecu_adaptor:extract(OffCurve, PreSig, Sig)),

  %% Tampered pre-signature or message fails pre_verify
  #{r := R, s_hat := SHat, needs_negation := Neg} = PreSig,
  <<S0:8, SRest/binary>> = SHat,
  ?assertNot(ecu_adaptor:pre_verify(PKXOnly, EncPK, <<"wrong msg">>, PreSig)),
  ?assertNot(
    ecu_adaptor:pre_verify(PKXOnly, EncPK, Msg, PreSig#{s_hat := <<(S0 bxor 1):8, SRest/binary>>})
  ),
  ?assertNot(ecu_adaptor:pre_verify(PKXOnly, EncPK, Msg, PreSig#{needs_negation := not Neg})),

  %% Wrong witness fails BIP-340 verify and extraction
  WrongY = <<10:256>>,
  {ok, WrongSig} = ecu_adaptor:adapt(WrongY, PreSig),
  ?assertNot(ecu_schnorr:verify(WrongSig, Msg, PKXOnly)),
  ?assertEqual({error, extraction_failed}, ecu_adaptor:extract(EncPK, PreSig, WrongSig)),

  %% Mismatched R in extract
  <<R0:8, RRest/binary>> = R,
  <<_SigR:32/binary, SigS:32/binary>> = Sig,
  ?assertEqual(
    {error, r_mismatch},
    ecu_adaptor:extract(EncPK, PreSig, <<(R0 bxor 1):8, RRest/binary, SigS:32/binary>>)
  ),

  %% Invalid decode_pre_sig
  ?assertEqual(
    {error, invalid_pre_sig}, ecu_adaptor:decode_pre_sig(<<R:32/binary, SHat:32/binary, 2:8>>)
  ),
  ?assertEqual(
    {error, invalid_pre_sig}, ecu_adaptor:decode_pre_sig(<<R:32/binary, Order:32/binary, 0:8>>)
  ).

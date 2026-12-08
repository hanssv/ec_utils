%%%-------------------------------------------------------------------
%%% @doc
%%% QuickCheck properties for BIP-340 Schnorr Adaptor Signatures (`ecu_adaptor`).
%%%
%%% Includes differential checks against `ecu_adaptor_nif` (`schnorr_fun` Rust
%%% crate) and adversarial/negative properties for tampered pre-signatures,
%%% wrong witnesses, out-of-range scalars, and off-curve encryption points.
%%% @end
%%%-------------------------------------------------------------------
-module(adaptor_eqc).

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

gen_oob_scalar() ->
  N = ecu_secp256k1:n(),
  oneof([
    <<0:256>>,
    <<N:256/big-unsigned-integer>>,
    ?LET(K, choose(1, 1000), <<(N + K):256/big-unsigned-integer>>)
  ]).

gen_off_curve_point() ->
  oneof([
    <<2:8, 0:256>>,
    <<3:8, 0:256>>,
    <<4:8, 1:256>>,
    <<2:8, (ecu_secp256k1:p()):256/big-unsigned-integer>>
  ]).

flip_byte_at(Bin, Idx) ->
  Pos = Idx rem byte_size(Bin),
  <<Pre:Pos/binary, B:8, Post/binary>> = Bin,
  <<Pre/binary, (B bxor 16#01):8, Post/binary>>.

%% ===================================================================
%% Properties
%% ===================================================================

prop_adaptor_lifecycle_and_nif() ->
  ?FORALL(
    {SK, YSec, Msg, Aux},
    {gen_sk(), gen_sk(), binary(), binary(32)},
    begin
      #{public := PKXOnly} = ecu_schnorr:sign_keypair_from_secret(SK),
      {ok, EncPK} = ecu_adaptor:encryption_key(YSec),
      {ok, PreSig} = ecu_adaptor:pre_sign(SK, EncPK, Msg, Aux),
      PreOk = ecu_adaptor:pre_verify(PKXOnly, EncPK, Msg, PreSig),
      {ok, Sig} = ecu_adaptor:adapt(YSec, PreSig),
      VerifyOk = ecu_schnorr:verify(Sig, Msg, PKXOnly),
      ExtractOk = ecu_adaptor:extract(EncPK, PreSig, Sig) =:= {ok, YSec},

      NifOk =
        case ecu_adaptor_nif:is_available() of
          true ->
            #{r := R, s_hat := SHat, needs_negation := Neg} = PreSig,
            RustPreVer = ecu_adaptor_nif:pre_verify(PKXOnly, EncPK, Msg, R, SHat, Neg),
            RustSig = ecu_adaptor_nif:adapt(YSec, R, SHat, Neg),
            {RustR, RustSHat, RustNeg} = ecu_adaptor_nif:pre_sign(SK, EncPK, Msg),
            RustPreSig = #{r => RustR, s_hat => RustSHat, needs_negation => RustNeg},
            ErlPreVerRust = ecu_adaptor:pre_verify(PKXOnly, EncPK, Msg, RustPreSig),
            {ok, ErlSigFromRust} = ecu_adaptor:adapt(YSec, RustPreSig),
            RustExtracted = ecu_adaptor_nif:extract(
              EncPK, RustR, RustSHat, RustNeg, ErlSigFromRust
            ),
            RustPreVer andalso
              RustSig =:= Sig andalso
              ErlPreVerRust andalso
              ecu_schnorr:verify(ErlSigFromRust, Msg, PKXOnly) andalso
              RustExtracted =:= YSec;
          false ->
            true
        end,

      PreOk andalso VerifyOk andalso ExtractOk andalso NifOk
    end
  ).

prop_encode_decode_pre_sig() ->
  ?FORALL(
    {SK, YSec, Msg, Aux, BadNeg},
    {gen_sk(), gen_sk(), binary(), binary(32), choose(2, 255)},
    begin
      {ok, EncPK} = ecu_adaptor:encryption_key(YSec),
      {ok, PreSig} = ecu_adaptor:pre_sign(SK, EncPK, Msg, Aux),
      Bin = ecu_adaptor:encode_pre_sig(PreSig),
      RoundtripOk = byte_size(Bin) =:= 65 andalso ecu_adaptor:decode_pre_sig(Bin) =:= {ok, PreSig},
      <<Pre64:64/binary, _:8>> = Bin,
      BadNegOk = ecu_adaptor:decode_pre_sig(<<Pre64/binary, BadNeg:8>>) =:= {error, invalid_pre_sig},
      TruncOk = ecu_adaptor:decode_pre_sig(Pre64) =:= {error, invalid_pre_sig},
      RoundtripOk andalso BadNegOk andalso TruncOk
    end
  ).

prop_reject_tampered_pre_sig() ->
  ?FORALL(
    {SK, YSec, Msg, Aux, TamperKind, ByteIdx},
    {gen_sk(), gen_sk(), binary(), binary(32), oneof([s_hat, neg, msg]), choose(0, 31)},
    begin
      #{public := PKXOnly} = ecu_schnorr:sign_keypair_from_secret(SK),
      {ok, EncPK} = ecu_adaptor:encryption_key(YSec),
      {ok, PreSig} = ecu_adaptor:pre_sign(SK, EncPK, Msg, Aux),
      case TamperKind of
        s_hat ->
          SHat = maps:get(s_hat, PreSig),
          not ecu_adaptor:pre_verify(
            PKXOnly, EncPK, Msg, PreSig#{s_hat := flip_byte_at(SHat, ByteIdx)}
          );
        neg ->
          Neg = maps:get(needs_negation, PreSig),
          not ecu_adaptor:pre_verify(PKXOnly, EncPK, Msg, PreSig#{needs_negation := not Neg});
        msg ->
          not ecu_adaptor:pre_verify(PKXOnly, EncPK, <<Msg/binary, 0>>, PreSig)
      end
    end
  ).

prop_reject_invalid_scalars_and_points() ->
  ?FORALL(
    {BadSK, BadPt, ValidSK, ValidY},
    {gen_oob_scalar(), gen_off_curve_point(), gen_sk(), gen_sk()},
    begin
      #{public := PKXOnly} = ecu_schnorr:sign_keypair_from_secret(ValidSK),
      {ok, EncPK} = ecu_adaptor:encryption_key(ValidY),
      {ok, PreSig} = ecu_adaptor:pre_sign(ValidSK, EncPK, <<"m">>, <<1:256>>),
      ecu_adaptor:encryption_key(BadSK) =:= {error, invalid_scalar} andalso
        ecu_adaptor:pre_sign(BadSK, EncPK, <<"m">>, <<1:256>>) =:= {error, invalid_argument} andalso
        ecu_adaptor:adapt(BadSK, PreSig) =:= {error, invalid_argument} andalso
        ecu_adaptor:pre_sign(ValidSK, BadPt, <<"m">>, <<1:256>>) =:= {error, invalid_pubkey} andalso
        not ecu_adaptor:pre_verify(PKXOnly, BadPt, <<"m">>, PreSig)
    end
  ).

prop_wrong_witness_fails_verify_and_extract() ->
  ?FORALL(
    {SK, Y1, Y2, Msg, Aux},
    {gen_sk(), gen_sk(), gen_sk(), binary(), binary(32)},
    ?IMPLIES(
      Y1 =/= Y2,
      begin
        #{public := PKXOnly} = ecu_schnorr:sign_keypair_from_secret(SK),
        {ok, EncPK1} = ecu_adaptor:encryption_key(Y1),
        {ok, PreSig} = ecu_adaptor:pre_sign(SK, EncPK1, Msg, Aux),
        {ok, WrongSig} = ecu_adaptor:adapt(Y2, PreSig),
        not ecu_schnorr:verify(WrongSig, Msg, PKXOnly) andalso
          ecu_adaptor:extract(EncPK1, PreSig, WrongSig) =:= {error, extraction_failed}
      end
    )
  ).

%%%-------------------------------------------------------------------
%%% @doc
%%% QuickCheck properties for NIST P-256 (`ecu_p256'), NIST P-384
%%% (`ecu_p384'), `ecu_ecdh', and RFC 10042 Hybrid KEX (`ecu_rfc10042').
%%% @end
%%%-------------------------------------------------------------------
-module(nist_ec_eqc).

-include_lib("eqc/include/eqc.hrl").

-compile([export_all, nowarn_export_all]).

%% ===================================================================
%% Generators
%% ===================================================================

gen_p256_secret() ->
  N = ecu_p256:order(),
  ?LET(K, choose(1, N - 1), <<K:256>>).

gen_p384_secret() ->
  N = ecu_p384:order(),
  ?LET(K, choose(1, N - 1), <<K:384>>).

gen_invalid_p256_point() ->
  {GX, GY} = ecu_p256:generator(),
  P = ecu_p256:prime(),
  oneof([
    <<>>,
    <<0:8, GX:256, GY:256>>,
    <<5:8, GX:256>>,
    <<4:8, GX:256, (GY + 1):256>>,
    <<4:8, P:256, GY:256>>,
    <<2:8, P:256>>,
    binary(32),
    binary(64)
  ]).

gen_invalid_p384_point() ->
  {GX, GY} = ecu_p384:generator(),
  P = ecu_p384:prime(),
  oneof([
    <<>>,
    <<0:8, GX:384, GY:384>>,
    <<5:8, GX:384>>,
    <<4:8, GX:384, (GY + 1):384>>,
    <<4:8, P:384, GY:384>>,
    <<2:8, P:384>>,
    binary(48),
    binary(96)
  ]).

%% ===================================================================
%% Properties
%% ===================================================================

prop_p256_ecdh_and_encoding_matches_otp() ->
  ?FORALL(
    {PrivA, PrivB, UseComp},
    {gen_p256_secret(), gen_p256_secret(), bool()},
    begin
      {ok, {PubA, PrivA}} = ecu_p256:keypair_from_secret(PrivA),
      {ok, {PubB, PrivB}} = ecu_p256:keypair_from_secret(PrivB),
      OtpPubB = crypto:generate_key(ecdh, secp256r1, PrivB),
      OtpSS = crypto:compute_key(ecdh, PubB, PrivA, secp256r1),
      PeerPubB =
        case UseComp of
          true -> ecu_p256:compress(ecu_p256:decompress(PubB));
          false -> PubB
        end,
      {ok, EcuSS} = ecu_p256:ecdh(PrivA, PeerPubB),
      EcdhSS = ecu_ecdh:compute_key(secp256r1, PeerPubB, PrivA),
      {ok, PtA} = ecu_p256:decode(PubA),
      {ok, PtB} = ecu_p256:decode(PeerPubB),
      OtpPubB =:= {PubB, PrivB} andalso
        EcuSS =:= OtpSS andalso
        EcdhSS =:= OtpSS andalso
        ecu_p256:on_curve(PtA) andalso
        ecu_p256:on_curve(PtB)
    end
  ).

prop_p384_ecdh_and_encoding_matches_otp() ->
  ?FORALL(
    {PrivA, PrivB, UseComp},
    {gen_p384_secret(), gen_p384_secret(), bool()},
    begin
      {ok, {PubA, PrivA}} = ecu_p384:keypair_from_secret(PrivA),
      {ok, {PubB, PrivB}} = ecu_p384:keypair_from_secret(PrivB),
      OtpPubB = crypto:generate_key(ecdh, secp384r1, PrivB),
      OtpSS = crypto:compute_key(ecdh, PubB, PrivA, secp384r1),
      PeerPubB =
        case UseComp of
          true -> ecu_p384:compress(ecu_p384:decompress(PubB));
          false -> PubB
        end,
      {ok, EcuSS} = ecu_p384:ecdh(PrivA, PeerPubB),
      EcdhSS = ecu_ecdh:compute_key(secp384r1, PeerPubB, PrivA),
      {ok, PtA} = ecu_p384:decode(PubA),
      {ok, PtB} = ecu_p384:decode(PeerPubB),
      OtpPubB =:= {PubB, PrivB} andalso
        EcuSS =:= OtpSS andalso
        EcdhSS =:= OtpSS andalso
        ecu_p384:on_curve(PtA) andalso
        ecu_p384:on_curve(PtB)
    end
  ).

prop_reject_invalid_points_and_scalars() ->
  ?FORALL(
    {Bad256, Bad384},
    {gen_invalid_p256_point(), gen_invalid_p384_point()},
    begin
      N256 = ecu_p256:order(),
      N384 = ecu_p384:order(),
      ecu_p256:decode(Bad256) =:= {error, invalid_point} andalso
        ecu_p384:decode(Bad384) =:= {error, invalid_point} andalso
        ecu_p256:keypair_from_secret(<<0:256>>) =:= {error, invalid_scalar} andalso
        ecu_p256:keypair_from_secret(<<N256:256>>) =:= {error, invalid_scalar} andalso
        ecu_p384:keypair_from_secret(<<0:384>>) =:= {error, invalid_scalar} andalso
        ecu_p384:keypair_from_secret(<<N384:384>>) =:= {error, invalid_scalar}
    end
  ).

prop_rfc10042_roundtrip_and_tamper() ->
  ?FORALL(
    {Method, ByteIdx},
    {
      oneof(['mlkem768nistp256-sha256', 'mlkem1024nistp384-sha384', 'mlkem768x25519-sha256']),
      choose(0, 1500)
    },
    begin
      {ok, QC, CState} = ecu_rfc10042:client_init(Method),
      {ok, QS, ServerSS} = ecu_rfc10042:server_exchange(Method, QC),
      {ok, ClientSS} = ecu_rfc10042:client_finish(CState, QS),
      Pos = ByteIdx rem byte_size(QS),
      <<Pre:Pos/binary, B:8, Post/binary>> = QS,
      BadQS = <<Pre/binary, (B bxor 16#01):8, Post/binary>>,
      TamperRes =
        case ecu_rfc10042:client_finish(CState, BadQS) of
          {ok, BadSS} -> BadSS =/= ClientSS;
          {error, _} -> true
        end,
      ServerSS =:= ClientSS andalso TamperRes
    end
  ).

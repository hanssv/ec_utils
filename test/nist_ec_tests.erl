%%%-------------------------------------------------------------------
%%% @doc
%%% EUnit tests for NIST P-256 (`ecu_p256'), NIST P-384 (`ecu_p384'),
%%% ECDH integration (`ecu_ecdh'), and RFC 10042 Hybrid KEX (`ecu_rfc10042').
%%% @end
%%%-------------------------------------------------------------------
-module(nist_ec_tests).

-include_lib("eunit/include/eunit.hrl").

p256_group_laws_and_encoding_test() ->
  G = ecu_p256:generator(),
  N = ecu_p256:order(),
  ?assert(ecu_p256:on_curve(G)),
  ?assertNot(ecu_p256:on_curve(infinity)),
  ?assertEqual(infinity, ecu_p256:p_add(G, ecu_p256:p_neg(G))),
  ?assertEqual(ecu_p256:p_double(G), ecu_p256:p_add(G, G)),
  ?assertEqual(ecu_p256:p_neg(G), ecu_p256:scalar_mul_base(N - 1)),
  ?assertEqual(ecu_p256:p_neg(G), ecu_p256:scalar_mul(N - 1, G)),
  ?assertEqual(infinity, ecu_p256:scalar_mul(N, G)),
  ?assertEqual(infinity, ecu_p256:scalar_mul_base(N)),
  Comp = ecu_p256:encode(G, compressed),
  Uncomp = ecu_p256:encode(G, uncompressed),
  ?assertEqual(33, byte_size(Comp)),
  ?assertEqual(65, byte_size(Uncomp)),
  ?assertEqual({ok, G}, ecu_p256:decode(Comp)),
  ?assertEqual({ok, G}, ecu_p256:decode(Uncomp)).

p384_group_laws_and_encoding_test() ->
  G = ecu_p384:generator(),
  N = ecu_p384:order(),
  ?assert(ecu_p384:on_curve(G)),
  ?assertNot(ecu_p384:on_curve(infinity)),
  ?assertEqual(infinity, ecu_p384:p_add(G, ecu_p384:p_neg(G))),
  ?assertEqual(ecu_p384:p_double(G), ecu_p384:p_add(G, G)),
  ?assertEqual(ecu_p384:p_neg(G), ecu_p384:scalar_mul_base(N - 1)),
  ?assertEqual(ecu_p384:p_neg(G), ecu_p384:scalar_mul(N - 1, G)),
  ?assertEqual(infinity, ecu_p384:scalar_mul(N, G)),
  ?assertEqual(infinity, ecu_p384:scalar_mul_base(N)),
  Comp = ecu_p384:encode(G, compressed),
  Uncomp = ecu_p384:encode(G, uncompressed),
  ?assertEqual(49, byte_size(Comp)),
  ?assertEqual(97, byte_size(Uncomp)),
  ?assertEqual({ok, G}, ecu_p384:decode(Comp)),
  ?assertEqual({ok, G}, ecu_p384:decode(Uncomp)).

p256_ecdh_otp_differential_test() ->
  {<<_:65/binary>> = PubA_otp, <<_:32/binary>> = PrivA} = crypto:generate_key(ecdh, secp256r1),
  {<<_:65/binary>> = PubB_otp, <<_:32/binary>> = PrivB} = crypto:generate_key(ecdh, secp256r1),
  {PubA_ecu, PrivA} = ecu_ecdh:keypair_from_seed(secp256r1, PrivA),
  {PubB_ecu, PrivB} = ecu_ecdh:keypair_from_seed(p256, PrivB),
  ?assertEqual(PubA_otp, PubA_ecu),
  ?assertEqual(PubB_otp, PubB_ecu),
  OtpSS = crypto:compute_key(ecdh, PubB_otp, PrivA, secp256r1),
  ?assertEqual(OtpSS, ecu_ecdh:compute_key(secp256r1, PubB_otp, PrivA)),
  ?assertEqual(OtpSS, ecu_ecdh:compute_key(p256, PubA_otp, PrivB)),
  %% Also test compressed peer point
  CompB = ecu_p256:compress(ecu_p256:decompress(PubB_otp)),
  ?assertEqual(OtpSS, ecu_ecdh:compute_key(secp256r1, CompB, PrivA)).

p384_ecdh_otp_differential_test() ->
  {<<_:97/binary>> = PubA_otp, <<_:48/binary>> = PrivA} = crypto:generate_key(ecdh, secp384r1),
  {<<_:97/binary>> = PubB_otp, <<_:48/binary>> = PrivB} = crypto:generate_key(ecdh, secp384r1),
  {PubA_ecu, PrivA} = ecu_ecdh:keypair_from_seed(secp384r1, PrivA),
  {PubB_ecu, PrivB} = ecu_ecdh:keypair_from_seed(p384, PrivB),
  ?assertEqual(PubA_otp, PubA_ecu),
  ?assertEqual(PubB_otp, PubB_ecu),
  OtpSS = crypto:compute_key(ecdh, PubB_otp, PrivA, secp384r1),
  ?assertEqual(OtpSS, ecu_ecdh:compute_key(secp384r1, PubB_otp, PrivA)),
  ?assertEqual(OtpSS, ecu_ecdh:compute_key(p384, PubA_otp, PrivB)),
  %% Also test compressed peer point
  CompB = ecu_p384:compress(ecu_p384:decompress(PubB_otp)),
  ?assertEqual(OtpSS, ecu_ecdh:compute_key(secp384r1, CompB, PrivA)).

negative_points_and_scalars_test() ->
  {GX256, GY256} = ecu_p256:generator(),
  P256 = ecu_p256:prime(),
  N256 = ecu_p256:order(),
  %% Off-curve, bad prefix, infinity, coordinates >= P
  ?assertEqual({error, invalid_point}, ecu_p256:decode(<<0:8, GX256:256, GY256:256>>)),
  ?assertEqual({error, invalid_point}, ecu_p256:decode(<<5:8, GX256:256>>)),
  ?assertEqual({error, invalid_point}, ecu_p256:decode(<<4:8, GX256:256, (GY256 + 1):256>>)),
  ?assertEqual({error, invalid_point}, ecu_p256:decode(<<4:8, P256:256, GY256:256>>)),
  ?assertEqual({error, invalid_point}, ecu_p256:decode(<<>>)),
  ?assertError(infinity_point, ecu_p256:encode(infinity, compressed)),
  ?assertError(invalid_point, ecu_p256:scalar_mul(1, {GX256, GY256 + 1})),
  ?assertError(badarg, ecu_p256:scalar_mul(-1, {GX256, GY256})),
  %% Invalid scalars: 0, N, N+1, wrong length
  ?assertEqual({error, invalid_scalar}, ecu_p256:keypair_from_secret(<<0:256>>)),
  ?assertEqual({error, invalid_scalar}, ecu_p256:keypair_from_secret(<<N256:256>>)),
  ?assertEqual({error, invalid_scalar}, ecu_p256:keypair_from_secret(<<1:248>>)),
  ?assertError(badarg, ecu_ecdh:keypair_from_seed(secp256r1, <<0:256>>)),
  ?assertError(badarg, ecu_ecdh:keypair_from_seed(secp256r1, <<N256:256>>)),
  ?assertError(badarg, ecu_ecdh:compute_key(secp256r1, <<4:8, GX256:256, (GY256 + 1):256>>, <<1:256>>)),

  %% P-384 negative checks
  {GX384, GY384} = ecu_p384:generator(),
  P384 = ecu_p384:prime(),
  N384 = ecu_p384:order(),
  ?assertEqual({error, invalid_point}, ecu_p384:decode(<<4:8, GX384:384, (GY384 + 1):384>>)),
  ?assertEqual({error, invalid_point}, ecu_p384:decode(<<4:8, P384:384, GY384:384>>)),
  ?assertEqual({error, invalid_point}, ecu_p384:decode(<<2:8, P384:384>>)),
  ?assertEqual({error, invalid_scalar}, ecu_p384:keypair_from_secret(<<0:384>>)),
  ?assertEqual({error, invalid_scalar}, ecu_p384:keypair_from_secret(<<N384:384>>)).

rfc10042_all_methods_roundtrip_test() ->
  lists:foreach(
    fun(Method) ->
      {ok, QC, ClientState} = ecu_rfc10042:client_init(Method),
      {ok, QS, ServerSS} = ecu_rfc10042:server_exchange(Method, QC),
      {ok, ClientSS} = ecu_rfc10042:client_finish(ClientState, QS),
      ?assertEqual(ServerSS, ClientSS)
    end,
    ['mlkem768nistp256-sha256', 'mlkem1024nistp384-sha384', 'mlkem768x25519-sha256']
  ).

rfc10042_compressed_and_otp_interop_test() ->
  %% P-256 with compressed peer points
  {ok, <<Ek768:1184/binary, UncompP256:65/binary>>, CState256} =
    ecu_rfc10042:client_init('mlkem768nistp256-sha256'),
  CompP256 = ecu_p256:compress(ecu_p256:decompress(UncompP256)),
  {ok, <<Ct768:1088/binary, SrvUncomp256:65/binary>>, SrvSS256} =
    ecu_rfc10042:server_exchange('mlkem768nistp256-sha256', <<Ek768/binary, CompP256/binary>>),
  SrvComp256 = ecu_p256:compress(ecu_p256:decompress(SrvUncomp256)),
  ?assertEqual(
    {ok, SrvSS256},
    ecu_rfc10042:client_finish(CState256, <<Ct768/binary, SrvComp256/binary>>)
  ),

  %% P-384 with compressed peer points
  {ok, <<Ek1024:1568/binary, UncompP384:97/binary>>, CState384} =
    ecu_rfc10042:client_init('mlkem1024nistp384-sha384'),
  CompP384 = ecu_p384:compress(ecu_p384:decompress(UncompP384)),
  {ok, <<Ct1024:1568/binary, SrvUncomp384:97/binary>>, SrvSS384} =
    ecu_rfc10042:server_exchange('mlkem1024nistp384-sha384', <<Ek1024/binary, CompP384/binary>>),
  SrvComp384 = ecu_p384:compress(ecu_p384:decompress(SrvUncomp384)),
  ?assertEqual(
    {ok, SrvSS384},
    ecu_rfc10042:client_finish(CState384, <<Ct1024/binary, SrvComp384/binary>>)
  ),

  %% OTP 29 crypto cross-check when mlkem768 is available
  case
    erlang:function_exported(crypto, encapsulate_key, 2) andalso
      try
        lists:member(mlkem768, crypto:supports(kems))
      catch
        _:_ -> false
      end
  of
    true ->
      {ok, <<EkOtp:1184/binary, QCP256:65/binary>>, StOtp} =
        ecu_rfc10042:client_init('mlkem768nistp256-sha256'),
      {KPq, CtOtp} = erlang:apply(crypto, encapsulate_key, [mlkem768, EkOtp]),
      {<<_:65/binary>> = QSP256, <<_:32/binary>> = PrivOtp} = crypto:generate_key(ecdh, secp256r1),
      KCl = crypto:compute_key(ecdh, QCP256, PrivOtp, secp256r1),
      true = is_binary(KPq) andalso is_binary(CtOtp),
      ExpectedSS = crypto:hash(sha256, <<KPq/binary, KCl/binary>>),
      ?assertEqual(
        {ok, ExpectedSS},
        ecu_rfc10042:client_finish(StOtp, <<CtOtp/binary, QSP256/binary>>)
      );
    false ->
      ok
  end.

rfc10042_negative_test() ->
  {ok, QC256, CState256} = ecu_rfc10042:client_init('mlkem768nistp256-sha256'),
  <<Ek768:1184/binary, _/binary>> = QC256,
  %% Invalid ML-KEM public key (all 0xFF => coefficients >= 3329)
  BadEk = binary:copy(<<16#FF>>, 1184),
  {GoodP256, _} = ecu_p256:keypair(),
  ?assertEqual(
    {error, invalid_kem_key},
    ecu_rfc10042:server_exchange('mlkem768nistp256-sha256', <<BadEk/binary, GoodP256/binary>>)
  ),
  %% Off-curve P-256 point
  {GX, GY} = ecu_p256:generator(),
  BadP256 = <<4:8, GX:256, (GY + 1):256>>,
  ?assertEqual(
    {error, invalid_point},
    ecu_rfc10042:server_exchange('mlkem768nistp256-sha256', <<Ek768/binary, BadP256/binary>>)
  ),
  %% Invalid QS in client_finish
  ?assertEqual(
    {error, invalid_payload},
    ecu_rfc10042:client_finish(CState256, <<1, 2, 3>>)
  ),
  %% Non-contributory X25519 small-order point in mlkem768x25519-sha256
  ?assertEqual(
    {error, small_order_point},
    ecu_rfc10042:server_exchange('mlkem768x25519-sha256', <<Ek768/binary, 0:256>>)
  ).

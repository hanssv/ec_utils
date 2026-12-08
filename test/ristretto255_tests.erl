%%%-------------------------------------------------------------------
%%% @doc
%%% EUnit tests for ristretto255 (RFC 9496) in `ecu_ristretto255`.
%%% @end
%%%-------------------------------------------------------------------
-module(ristretto255_tests).

-include_lib("eunit/include/eunit.hrl").

%% ===================================================================
%% RFC 9496 & curve25519-dalek Cross-Checks
%% ===================================================================

basepoint_multiples_test() ->
  %% RFC 9496 Appendix A.1: 0*B .. 3*B
  V0 = binary:decode_hex(<<"0000000000000000000000000000000000000000000000000000000000000000">>),
  V1 = binary:decode_hex(<<"e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76">>),
  V2 = binary:decode_hex(<<"6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919">>),
  V3 = binary:decode_hex(<<"94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259">>),

  ?assertEqual(V0, ecu_ristretto255:encode(ecu_ristretto255:identity())),
  ?assertEqual(V1, ecu_ristretto255:encode(ecu_ristretto255:basepoint())),
  ?assertEqual(V2, ecu_ristretto255:encode(ecu_ristretto255:scalar_mul_base(2))),
  ?assertEqual(V3, ecu_ristretto255:encode(ecu_ristretto255:scalar_mul_base(3))),

  lists:foreach(
    fun(V) ->
      {ok, Pt} = ecu_ristretto255:decode(V),
      ?assertEqual(V, ecu_ristretto255:encode(Pt))
    end,
    [V0, V1, V2, V3]
  ).

from_uniform_bytes_and_hash_test() ->
  %% RFC 9496 Appendix A.2 vector
  In64 = binary:decode_hex(
    <<
      "5d1be09e3d0c82fc538112490e35701979d99e06ca3e2b5b54bffe8b4dc772c1"
      "4d98b696a1bbfb5ca32c436cc61c16563790306c79eaca7705668b47dffe5bb6"
    >>
  ),
  Expected = binary:decode_hex(
    <<"3066f82a1a747d45120d1740f14358531a8f04bbffe6a819f86dfe50f44a0a46">>
  ),
  Pt = ecu_ristretto255:from_uniform_bytes(In64),
  ?assertEqual(Expected, ecu_ristretto255:encode(Pt)),

  Msg = <<"RFC 9496 ristretto255 hash_from_bytes test">>,
  HPt = ecu_ristretto255:hash_from_bytes(Msg),
  HEnc = ecu_ristretto255:encode(HPt),
  ?assertMatch({ok, _}, ecu_ristretto255:decode(HEnc)),

  case ecu_ristretto255_nif:is_available() of
    true ->
      ?assertEqual(Expected, ecu_ristretto255_nif:from_uniform_bytes(In64)),
      ?assertEqual(HEnc, ecu_ristretto255_nif:hash_from_bytes(Msg)),
      S = <<7:256/little-unsigned-integer>>,
      ?assertEqual(
        ecu_ristretto255:encode(ecu_ristretto255:scalar_mul(S, HPt)),
        ecu_ristretto255_nif:scalar_mul(S, HEnc)
      ),
      ?assertEqual(
        ecu_ristretto255:encode(ecu_ristretto255:add(Pt, HPt)),
        ecu_ristretto255_nif:add(Expected, HEnc)
      );
    false ->
      ok
  end.

torsion_equivalence_test() ->
  %% Adding any of the 8 Ed25519 cofactor-torsion points preserves Ristretto equivalence
  P = ecu_ristretto255:scalar_mul_base(42),
  PEnc = ecu_ristretto255:encode(P),
  Torsion8 = ecu_ed25519:decompress(
    <<16#26, 16#e8, 16#95, 16#8f, 16#c2, 16#b2, 16#27, 16#b0, 16#45, 16#c3, 16#f4, 16#89, 16#f2, 16#ef,
      16#98, 16#f0, 16#d5, 16#df, 16#ac, 16#05, 16#d3, 16#c6, 16#33, 16#39, 16#b1, 16#38, 16#02, 16#88,
      16#6d, 16#53, 16#fc, 16#85>>
  ),
  lists:foreach(
    fun(K) ->
      Tk = ecu_ed25519:scalar_mul_noclamp(K, Torsion8),
      Shifted = ecu_ed25519:p_add(P, Tk),
      ?assert(ecu_ristretto255:eq(P, Shifted)),
      ?assertEqual(PEnc, ecu_ristretto255:encode(Shifted))
    end,
    lists:seq(0, 6, 2)
  ).

%% ===================================================================
%% Negative & Non-Canonical Encoding Tests (RFC 9496 Appendix B)
%% ===================================================================

invalid_encodings_test() ->
  InvalidHexes = [
    %% Non-canonical field element (2^255 - 19 = p)
    <<"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f">>,
    %% High bit set (non-canonical >= 2^255)
    <<"0000000000000000000000000000000000000000000000000000000000000080">>,
    %% Negative (odd) scalar s
    <<"0100000000000000000000000000000000000000000000000000000000000000">>,
    %% Non-square / invalid invsqrt
    <<"0200000000000000000000000000000000000000000000000000000000000000">>,
    %% Negative x*y or y=0 from RFC 9496 Appendix B.2
    <<"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05">>,
    <<"00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f">>
  ],
  lists:foreach(
    fun(Hex) ->
      Bin = binary:decode_hex(Hex),
      ?assertEqual({error, invalid_encoding}, ecu_ristretto255:decode(Bin)),
      case ecu_ristretto255_nif:is_available() of
        true -> ?assertNot(ecu_ristretto255_nif:decode_valid(Bin));
        false -> ok
      end
    end,
    InvalidHexes
  ),
  ?assertEqual({error, invalid_encoding}, ecu_ristretto255:decode(<<0:248>>)),
  ?assertEqual({error, invalid_encoding}, ecu_ristretto255:decode(<<0:264>>)).

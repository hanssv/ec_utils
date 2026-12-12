%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang NIST P-256 (`secp256r1') elliptic curve arithmetic.
%%%
%%% Supports Jacobian projective arithmetic, SEC1 compressed (`0x02'/
%%% `0x03', 33 bytes) and uncompressed (`0x04', 65 bytes) point
%%% encoding/decoding, scalar multiplication, and ECDH key agreement.
%%%
%%% Reference:
%%%   SEC 2 / NIST FIPS 186-5
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_p256).

-typing([eqwalizer]).

-export([
  params/0,
  generator/0,
  order/0,
  prime/0,
  on_curve/1,
  encode/2,
  decode/1,
  compress/1,
  decompress/1,
  p_add/2,
  p_double/1,
  p_neg/1,
  scalar_mul/2,
  scalar_mul_base/1,
  valid_scalar/1,
  keypair/0,
  keypair_from_secret/1,
  ecdh/2
]).

-type pt_affine() :: ecu_nist_ec:pt_affine().

-export_type([pt_affine/0]).

-spec params() -> ecu_nist_ec:curve().
params() ->
  ecu_nist_ec:p256_params().

-spec generator() -> pt_affine().
generator() ->
  {
    16#6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    16#4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
  }.

-spec order() -> pos_integer().
order() ->
  16#FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551.

-spec prime() -> pos_integer().
prime() ->
  16#FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF.

-spec valid_scalar(integer()) -> boolean().
valid_scalar(K) ->
  ecu_nist_ec:valid_scalar(params(), K).

-spec on_curve(pt_affine()) -> boolean().
on_curve(Pt) ->
  ecu_nist_ec:on_curve(params(), Pt).

-spec encode(pt_affine(), compressed | uncompressed) -> binary().
encode(Pt, Format) ->
  ecu_nist_ec:encode(params(), Pt, Format).

-spec decode(binary()) -> {ok, pt_affine()} | {error, invalid_point}.
decode(Bin) ->
  ecu_nist_ec:decode(params(), Bin).

-spec compress(pt_affine()) -> <<_:264>>.
compress(Pt) ->
  <<Bin:33/binary>> = ecu_nist_ec:compress(params(), Pt),
  Bin.

-spec decompress(binary()) -> pt_affine().
decompress(Bin) ->
  ecu_nist_ec:decompress(params(), Bin).

-spec p_add(pt_affine(), pt_affine()) -> pt_affine().
p_add(P, Q) ->
  ecu_nist_ec:p_add(params(), P, Q).

-spec p_double(pt_affine()) -> pt_affine().
p_double(P) ->
  ecu_nist_ec:p_double(params(), P).

-spec p_neg(pt_affine()) -> pt_affine().
p_neg(P) ->
  ecu_nist_ec:p_neg(params(), P).

-spec scalar_mul(integer(), pt_affine()) -> pt_affine().
scalar_mul(K, Pt) ->
  ecu_nist_ec:scalar_mul(params(), K, Pt).

-spec scalar_mul_base(integer()) -> pt_affine().
scalar_mul_base(K) ->
  ecu_nist_ec:scalar_mul_base(params(), K).

-spec keypair() -> {<<_:520>>, <<_:256>>}.
keypair() ->
  Rand = ecu_compat:strong_rand_bytes(32),
  K = binary:decode_unsigned(Rand, big),
  N = order(),
  case K > 0 andalso K < N of
    true ->
      {ok, Pair} = keypair_from_secret(Rand),
      Pair;
    false ->
      keypair()
  end.

-spec keypair_from_secret(<<_:256>>) -> {ok, {<<_:520>>, <<_:256>>}} | {error, invalid_scalar}.
keypair_from_secret(Secret) when is_binary(Secret), byte_size(Secret) =:= 32 ->
  K = binary:decode_unsigned(Secret, big),
  case valid_scalar(K) of
    true ->
      Pt = scalar_mul_base(K),
      <<Pub:65/binary>> = encode(Pt, uncompressed),
      {ok, {Pub, Secret}};
    false ->
      {error, invalid_scalar}
  end;
keypair_from_secret(_) ->
  {error, invalid_scalar}.

-spec ecdh(binary() | pos_integer(), binary()) ->
  {ok, <<_:256>>} | {error, invalid_scalar | invalid_point}.
ecdh(Priv, PeerPubBin) ->
  case ecu_nist_ec:ecdh(params(), Priv, PeerPubBin) of
    {ok, <<SS:32/binary>>} -> {ok, SS};
    {error, Reason} -> {error, Reason}
  end.

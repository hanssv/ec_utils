%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang NIST P-384 (`secp384r1') elliptic curve arithmetic.
%%%
%%% Supports Jacobian projective arithmetic, SEC1 compressed (`0x02'/
%%% `0x03', 49 bytes) and uncompressed (`0x04', 97 bytes) point
%%% encoding/decoding, scalar multiplication, and ECDH key agreement.
%%%
%%% Reference:
%%%   SEC 2 / NIST FIPS 186-5
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_p384).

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
  ecu_nist_ec:p384_params().

-spec generator() -> pt_affine().
generator() ->
  {
    16#AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    16#3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F
  }.

-spec order() -> pos_integer().
order() ->
  16#FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973.

-spec prime() -> pos_integer().
prime() ->
  16#FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF.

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

-spec compress(pt_affine()) -> <<_:392>>.
compress(Pt) ->
  <<Bin:49/binary>> = ecu_nist_ec:compress(params(), Pt),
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

-spec keypair() -> {<<_:776>>, <<_:384>>}.
keypair() ->
  Rand = ecu_compat:strong_rand_bytes(48),
  K = binary:decode_unsigned(Rand, big),
  N = order(),
  case K > 0 andalso K < N of
    true ->
      {ok, Pair} = keypair_from_secret(Rand),
      Pair;
    false ->
      keypair()
  end.

-spec keypair_from_secret(<<_:384>>) -> {ok, {<<_:776>>, <<_:384>>}} | {error, invalid_scalar}.
keypair_from_secret(Secret) when is_binary(Secret), byte_size(Secret) =:= 48 ->
  K = binary:decode_unsigned(Secret, big),
  case valid_scalar(K) of
    true ->
      Pt = scalar_mul_base(K),
      <<Pub:97/binary>> = encode(Pt, uncompressed),
      {ok, {Pub, Secret}};
    false ->
      {error, invalid_scalar}
  end;
keypair_from_secret(_) ->
  {error, invalid_scalar}.

-spec ecdh(binary() | pos_integer(), binary()) ->
  {ok, <<_:384>>} | {error, invalid_scalar | invalid_point}.
ecdh(Priv, PeerPubBin) ->
  case ecu_nist_ec:ecdh(params(), Priv, PeerPubBin) of
    {ok, <<SS:48/binary>>} -> {ok, SS};
    {error, Reason} -> {error, Reason}
  end.

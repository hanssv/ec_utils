%%%-------------------------------------------------------------------
%%% @doc
%%% Shared pure-Erlang arithmetic for NIST prime elliptic curves
%%% with cofactor h = 1 and curve parameter a = -3 (mod p),
%%% supporting P-256 (`secp256r1') and P-384 (`secp384r1').
%%%
%%% Uses Jacobian projective coordinates (X, Y, Z) representing affine
%%% point (X / Z^2, Y / Z^3) with optimized a = -3 doubling.
%%%
%%% Reference:
%%%   SEC 2 / NIST FIPS 186-5
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_nist_ec).

-typing([eqwalizer]).

-export([
  p256_params/0,
  p384_params/0,
  on_curve/2,
  encode/3,
  decode/2,
  compress/2,
  decompress/2,
  p_add/3,
  p_double/2,
  p_neg/2,
  scalar_mul/3,
  scalar_mul_base/2,
  valid_scalar/2,
  ecdh/3
]).

-record(nist_curve, {
  id :: p256 | p384,
  p :: pos_integer(),
  b :: pos_integer(),
  n :: pos_integer(),
  gx :: non_neg_integer(),
  gy :: non_neg_integer(),
  coord_bytes :: 32 | 48
}).

-type curve() :: #nist_curve{}.
-type pt_affine() :: {non_neg_integer(), non_neg_integer()} | infinity.
-type pt_jacobian() :: {non_neg_integer(), non_neg_integer(), non_neg_integer()}.

-export_type([curve/0, pt_affine/0]).

%% ===================================================================
%% Curve Parameters (SEC 2 / FIPS 186-5)
%% ===================================================================

-spec p256_params() -> curve().
p256_params() ->
  #nist_curve{
    id = p256,
    p = 16#FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    b = 16#5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n = 16#FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    gx = 16#6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy = 16#4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    coord_bytes = 32
  }.

-spec p384_params() -> curve().
p384_params() ->
  #nist_curve{
    id = p384,
    p =
      16#FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    b =
      16#B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    n =
      16#FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    gx =
      16#AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy =
      16#3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    coord_bytes = 48
  }.

%% ===================================================================
%% Validation & Encoding
%% ===================================================================

-spec valid_scalar(curve(), integer()) -> boolean().
valid_scalar(#nist_curve{n = N}, K) when is_integer(K) ->
  K > 0 andalso K < N;
valid_scalar(_, _) ->
  false.

-spec on_curve(curve(), pt_affine()) -> boolean().
on_curve(#nist_curve{}, infinity) ->
  false;
on_curve(#nist_curve{p = P, b = B}, {X, Y}) when
  is_integer(X), is_integer(Y), X >= 0, X < P, Y >= 0, Y < P
->
  LHS = (Y * Y) rem P,
  RHS = (X * X * X - 3 * X + B) rem P,
  LHS =:= mod_pos(RHS, P);
on_curve(_, _) ->
  false.

-spec encode(curve(), pt_affine(), compressed | uncompressed) -> binary().
encode(#nist_curve{}, infinity, _) ->
  error(infinity_point);
encode(#nist_curve{coord_bytes = Bytes} = C, {X, Y} = Pt, compressed) ->
  case on_curve(C, Pt) of
    true ->
      Prefix = 2 + (Y band 1),
      <<Prefix:8, X:Bytes/big-unsigned-integer-unit:8>>;
    false ->
      error(invalid_point)
  end;
encode(#nist_curve{coord_bytes = Bytes} = C, {X, Y} = Pt, uncompressed) ->
  case on_curve(C, Pt) of
    true ->
      <<4:8, X:Bytes/big-unsigned-integer-unit:8, Y:Bytes/big-unsigned-integer-unit:8>>;
    false ->
      error(invalid_point)
  end.

-spec compress(curve(), pt_affine()) -> binary().
compress(C, Pt) ->
  encode(C, Pt, compressed).

-spec decode(curve(), binary()) -> {ok, pt_affine()} | {error, invalid_point}.
decode(#nist_curve{coord_bytes = Bytes, p = P, b = B} = C, Bin) when is_binary(Bin) ->
  UncompLen = 1 + 2 * Bytes,
  CompLen = 1 + Bytes,
  case Bin of
    <<4:8, X:Bytes/big-unsigned-integer-unit:8, Y:Bytes/big-unsigned-integer-unit:8>> when
      byte_size(Bin) =:= UncompLen
    ->
      case on_curve(C, {X, Y}) of
        true -> {ok, {X, Y}};
        false -> {error, invalid_point}
      end;
    <<Prefix:8, X:Bytes/big-unsigned-integer-unit:8>> when
      byte_size(Bin) =:= CompLen, (Prefix =:= 2 orelse Prefix =:= 3), X < P
    ->
      RHS = mod_pos((X * X * X - 3 * X + B) rem P, P),
      case p_sqrt(RHS, P) of
        {ok, Y0} ->
          Y =
            case (Y0 band 1) =:= (Prefix band 1) of
              true -> Y0;
              false -> P - Y0
            end,
          {ok, {X, Y}};
        error ->
          {error, invalid_point}
      end;
    _ ->
      {error, invalid_point}
  end;
decode(_, _) ->
  {error, invalid_point}.

-spec decompress(curve(), binary()) -> pt_affine().
decompress(C, Bin) ->
  case decode(C, Bin) of
    {ok, Pt} -> Pt;
    {error, Reason} -> error(Reason)
  end.

%% ===================================================================
%% Point Arithmetic & Scalar Multiplication
%% ===================================================================

-spec p_neg(curve(), pt_affine()) -> pt_affine().
p_neg(_, infinity) -> infinity;
p_neg(_, {X, 0}) -> {X, 0};
p_neg(#nist_curve{p = P}, {X, Y}) -> {X, P - Y}.

-spec p_add(curve(), pt_affine(), pt_affine()) -> pt_affine().
p_add(_, infinity, Q) ->
  Q;
p_add(_, P, infinity) ->
  P;
p_add(C, {X1, Y1}, {X2, Y2}) when X1 =:= X2 ->
  case (Y1 + Y2) rem C#nist_curve.p of
    0 -> infinity;
    _ -> p_double(C, {X1, Y1})
  end;
p_add(#nist_curve{p = P}, {X1, Y1}, {X2, Y2}) ->
  DX = mod_pos(X2 - X1, P),
  DY = mod_pos(Y2 - Y1, P),
  Lambda = (DY * p_inv(DX, P)) rem P,
  X3 = mod_pos((Lambda * Lambda - X1 - X2) rem P, P),
  Y3 = mod_pos((Lambda * (X1 - X3) - Y1) rem P, P),
  {X3, Y3}.

-spec p_double(curve(), pt_affine()) -> pt_affine().
p_double(_, infinity) ->
  infinity;
p_double(_, {_X, 0}) ->
  infinity;
p_double(#nist_curve{p = P}, {X, Y}) ->
  Lambda = (mod_pos((3 * X * X - 3) rem P, P) * p_inv((2 * Y) rem P, P)) rem P,
  X3 = mod_pos((Lambda * Lambda - 2 * X) rem P, P),
  Y3 = mod_pos((Lambda * (X - X3) - Y) rem P, P),
  {X3, Y3}.

-spec scalar_mul(curve(), integer(), pt_affine()) -> pt_affine().
scalar_mul(#nist_curve{}, 0, _) ->
  infinity;
scalar_mul(#nist_curve{}, _, infinity) ->
  infinity;
scalar_mul(#nist_curve{n = N} = C, K, Pt) when is_integer(K), K > 0 ->
  case on_curve(C, Pt) of
    true ->
      K1 = K rem N,
      case K1 of
        0 ->
          infinity;
        _ ->
          {PX, PY} = Pt,
          Table = build_window_table(C, Pt),
          Jac = scalar_mul_w4(C, K1, Table, {PX, PY, 1}),
          to_affine(C, Jac)
      end;
    false ->
      error(invalid_point)
  end;
scalar_mul(_, K, _) when is_integer(K), K < 0 ->
  error(badarg);
scalar_mul(_, _, _) ->
  error(badarg).

-spec scalar_mul_base(curve(), integer()) -> pt_affine().
scalar_mul_base(#nist_curve{n = N} = C, K) when is_integer(K), K >= 0 ->
  case K rem N of
    0 ->
      infinity;
    K1 ->
      Table = get_base_table(C),
      scalar_mul_base_loop(C, K1, 0, Table, {0, 1, 0})
  end;
scalar_mul_base(_, _) ->
  error(badarg).

-spec ecdh(curve(), binary() | pos_integer(), binary()) ->
  {ok, binary()} | {error, invalid_scalar | invalid_point}.
ecdh(#nist_curve{coord_bytes = Bytes} = C, Priv, PeerPubBin) when
  is_binary(Priv), byte_size(Priv) =:= Bytes
->
  ecdh(C, binary:decode_unsigned(Priv, big), PeerPubBin);
ecdh(#nist_curve{coord_bytes = Bytes, n = N} = C, K, PeerPubBin) when
  is_integer(K), K > 0, K < N, is_binary(PeerPubBin)
->
  case decode(C, PeerPubBin) of
    {ok, PeerPt} ->
      case scalar_mul(C, K, PeerPt) of
        infinity -> {error, invalid_point};
        {SX, _SY} -> {ok, <<SX:Bytes/big-unsigned-integer-unit:8>>}
      end;
    {error, invalid_point} ->
      {error, invalid_point}
  end;
ecdh(_, _, _) ->
  {error, invalid_scalar}.

%% ===================================================================
%% Jacobian Arithmetic (a = -3)
%% ===================================================================

-spec jac_double(curve(), pt_jacobian()) -> pt_jacobian().
jac_double(_, {_, _, 0} = Inf) ->
  Inf;
jac_double(#nist_curve{p = P}, {X, Y, Z}) ->
  ZZ = (Z * Z) rem P,
  M = (3 * mod_pos(X - ZZ, P) * ((X + ZZ) rem P)) rem P,
  Y2 = (Y * Y) rem P,
  S = (4 * X * Y2) rem P,
  X3 = mod_pos((M * M - 2 * S) rem P, P),
  Y4 = (Y2 * Y2) rem P,
  Y3 = mod_pos((M * (S - X3) - 8 * Y4) rem P, P),
  Z3 = (2 * Y * Z) rem P,
  {X3, Y3, Z3}.

-spec jac_add(curve(), pt_jacobian(), pt_jacobian()) -> pt_jacobian().
jac_add(_, {_, _, 0}, Q) ->
  Q;
jac_add(_, P, {_, _, 0}) ->
  P;
jac_add(#nist_curve{p = P} = C, {X1, Y1, Z1}, {X2, Y2, Z2}) ->
  Z1Z1 = (Z1 * Z1) rem P,
  Z2Z2 = (Z2 * Z2) rem P,
  U1 = (X1 * Z2Z2) rem P,
  U2 = (X2 * Z1Z1) rem P,
  S1 = (Y1 * Z2 * Z2Z2) rem P,
  S2 = (Y2 * Z1 * Z1Z1) rem P,
  H = mod_pos(U2 - U1, P),
  R = mod_pos(S2 - S1, P),
  case H of
    0 ->
      case R of
        0 -> jac_double(C, {X1, Y1, Z1});
        _ -> {0, 1, 0}
      end;
    _ ->
      HH = (H * H) rem P,
      HHH = (H * HH) rem P,
      V = (U1 * HH) rem P,
      X3 = mod_pos((R * R - HHH - 2 * V) rem P, P),
      Y3 = mod_pos((R * (V - X3) - S1 * HHH) rem P, P),
      Z3 = (H * Z1 * Z2) rem P,
      {X3, Y3, Z3}
  end.

-spec to_affine(curve(), pt_jacobian()) -> pt_affine().
to_affine(_, {_, _, 0}) ->
  infinity;
to_affine(#nist_curve{p = P}, {X, Y, Z}) ->
  ZInv = p_inv(Z, P),
  ZInv2 = (ZInv * ZInv) rem P,
  ZInv3 = (ZInv2 * ZInv) rem P,
  {(X * ZInv2) rem P, (Y * ZInv3) rem P}.

%% 4-bit windowed multiplication for arbitrary point
-spec build_window_table(curve(), pt_affine()) -> tuple().
build_window_table(C, {PX, PY}) ->
  P1 = {PX, PY, 1},
  build_window_loop(C, 2, 15, P1, P1, [P1, {0, 1, 0}]).

-spec build_window_loop(curve(), pos_integer(), pos_integer(), pt_jacobian(), pt_jacobian(), [
  pt_jacobian()
]) -> tuple().
build_window_loop(_, I, Max, _, _, Acc) when I > Max ->
  list_to_tuple(lists:reverse(Acc));
build_window_loop(C, I, Max, Base, Prev, Acc) ->
  Next = jac_add(C, Prev, Base),
  build_window_loop(C, I + 1, Max, Base, Next, [Next | Acc]).

-spec scalar_mul_w4(curve(), non_neg_integer(), tuple(), pt_jacobian()) -> pt_jacobian().
scalar_mul_w4(C, K, Table, _) ->
  Nibbles = extract_nibbles(K, []),
  scalar_mul_nibbles(C, Nibbles, Table, {0, 1, 0}).

-spec extract_nibbles(non_neg_integer(), [0..15]) -> [0..15].
extract_nibbles(0, Acc) -> Acc;
extract_nibbles(K, Acc) -> extract_nibbles(K bsr 4, [K band 15 | Acc]).

-spec scalar_mul_nibbles(curve(), [0..15], tuple(), pt_jacobian()) -> pt_jacobian().
scalar_mul_nibbles(_, [], _, Acc) ->
  Acc;
scalar_mul_nibbles(C, [0 | Rest], Table, Acc) ->
  Acc4 = jac_double(C, jac_double(C, jac_double(C, jac_double(C, Acc)))),
  scalar_mul_nibbles(C, Rest, Table, Acc4);
scalar_mul_nibbles(C, [W | Rest], Table, Acc) ->
  Acc4 = jac_double(C, jac_double(C, jac_double(C, jac_double(C, Acc)))),
  case element(W + 1, Table) of
    {X, Y, Z} when is_integer(X), X >= 0, is_integer(Y), Y >= 0, is_integer(Z), Z >= 0 ->
      scalar_mul_nibbles(C, Rest, Table, jac_add(C, Acc4, {X, Y, Z}))
  end.

%% Precomputed 4-bit-per-limb base-point table cached in persistent_term
-spec get_base_table(curve()) -> tuple().
get_base_table(#nist_curve{id = Id, gx = GX, gy = GY, coord_bytes = Bytes} = C) ->
  Key = {?MODULE, base_table, Id},
  case persistent_term:get(Key, undefined) of
    undefined ->
      NumWindows = Bytes * 2,
      Base = {GX, GY, 1},
      Table = build_base_table(C, 0, NumWindows, Base, []),
      persistent_term:put(Key, Table),
      Table;
    Table ->
      Table
  end.

-spec build_base_table(
  curve(), non_neg_integer(), pos_integer(), pt_jacobian(), [tuple()]
) -> tuple().
build_base_table(_, I, NumWindows, _, Acc) when I >= NumWindows ->
  list_to_tuple(lists:reverse(Acc));
build_base_table(C, I, NumWindows, Base, Acc) ->
  Window = build_window_loop(C, 2, 15, Base, Base, [Base, {0, 1, 0}]),
  NextBase = jac_double(C, jac_double(C, jac_double(C, jac_double(C, Base)))),
  build_base_table(C, I + 1, NumWindows, NextBase, [Window | Acc]).

-spec scalar_mul_base_loop(
  curve(), non_neg_integer(), non_neg_integer(), tuple(), pt_jacobian()
) -> pt_affine().
scalar_mul_base_loop(C, 0, _, _, Acc) ->
  to_affine(C, Acc);
scalar_mul_base_loop(C, K, WinIdx, Table, Acc) ->
  W = K band 15,
  NewAcc =
    case W of
      0 ->
        Acc;
      _ ->
        WinTuple = element(WinIdx + 1, Table),
        case WinTuple of
          T when is_tuple(T) ->
            case element(W + 1, T) of
              {X, Y, Z} when
                is_integer(X), X >= 0, is_integer(Y), Y >= 0, is_integer(Z), Z >= 0
              ->
                jac_add(C, Acc, {X, Y, Z})
            end
        end
    end,
  scalar_mul_base_loop(C, K bsr 4, WinIdx + 1, Table, NewAcc).

%% ===================================================================
%% Field Helpers
%% ===================================================================

-spec mod_pos(integer(), pos_integer()) -> non_neg_integer().
mod_pos(X, P) ->
  case X rem P of
    R when R < 0 -> R + P;
    R -> R
  end.

-spec p_inv(pos_integer(), pos_integer()) -> pos_integer().
p_inv(A, P) ->
  {G, X, _} = egcd(A rem P, P),
  case G of
    1 -> mod_pos(X, P);
    _ -> error(not_invertible)
  end.

-spec egcd(non_neg_integer(), non_neg_integer()) -> {non_neg_integer(), integer(), integer()}.
egcd(0, B) ->
  {B, 0, 1};
egcd(A, B) ->
  {G, X1, Y1} = egcd(B rem A, A),
  {G, Y1 - (B div A) * X1, X1}.

%% Both P-256 and P-384 have p === 3 (mod 4), so sqrt(x) = x^((p + 1) div 4) mod p.
-spec p_sqrt(non_neg_integer(), pos_integer()) -> {ok, non_neg_integer()} | error.
p_sqrt(0, _) ->
  {ok, 0};
p_sqrt(A, P) ->
  Exp = (P + 1) bsr 2,
  Y = pow_mod(A, Exp, P),
  case (Y * Y) rem P =:= A of
    true -> {ok, Y};
    false -> error
  end.

-spec pow_mod(non_neg_integer(), non_neg_integer(), pos_integer()) -> non_neg_integer().
pow_mod(Base, Exp, Mod) ->
  pow_mod_loop(Base rem Mod, Exp, Mod, 1).

-spec pow_mod_loop(
  non_neg_integer(), non_neg_integer(), pos_integer(), non_neg_integer()
) -> non_neg_integer().
pow_mod_loop(_, 0, _, Acc) ->
  Acc;
pow_mod_loop(Base, Exp, Mod, Acc) ->
  NewAcc =
    case Exp band 1 of
      1 -> (Acc * Base) rem Mod;
      0 -> Acc
    end,
  pow_mod_loop((Base * Base) rem Mod, Exp bsr 1, Mod, NewAcc).

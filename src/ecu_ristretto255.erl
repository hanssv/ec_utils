%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang implementation of the ristretto255 prime-order group (RFC 9496).
%%%
%%% Ristretto255 constructs a prime-order group of order
%%% L = 2^252 + 27742317777372353535851937790883648493 on top of Curve25519,
%%% eliminating cofactor-8 torsion issues.
%%%
%%% Reference:
%%%   RFC 9496: https://datatracker.ietf.org/doc/html/rfc9496
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_ristretto255).

-typing([eqwalizer]).

-include("ecu_ed25519.hrl").

-export([
  identity/0,
  basepoint/0,
  order/0,
  encode/1,
  decode/1,
  eq/2,
  add/2,
  sub/2,
  neg/1,
  double/1,
  scalar_mul/2,
  scalar_mul_base/1,
  multi_scalar_mul/1,
  from_uniform_bytes/1,
  hash_from_bytes/1
]).

-type point() :: ecu_ed25519:pt_hom_ext().
-type encoded() :: <<_:256>>.
-type scalar() :: non_neg_integer() | <<_:256>>.

-export_type([point/0, encoded/0, scalar/0]).

%% RFC 9496 constants over GF(2^255 - 19)
-define(SQRT_M1, 19681161376707505956807079304988542015446066515923890162744021073123829784752).
-define(INVSQRT_A_MINUS_D,
  54469307008909316920995813868745141605393597292927456921205312896311721017578
).
-define(ONE_MINUS_D_SQ,
  1159843021668779879193775521855586647937357759715417654439879720876111806838
).
-define(D_MINUS_ONE_SQ,
  40440834346308536858101042469323190826248399146238708352240133220865137265952
).
-define(SQRT_AD_MINUS_ONE,
  25063068953384623474111414158702152701244531502492656460079210482610430750235
).
%% (P - 5) / 8
-define(P_MINUS_5_OVER_8,
  7237005577332262213973186563042994240829374041602535252466099000494570602493
).

%% ===================================================================
%% Group Constants & Equality
%% ===================================================================

%% @doc Returns the ristretto255 identity element.
-spec identity() -> point().
identity() ->
  {0, 1, 1, 0}.

%% @doc Returns the ristretto255 basepoint (Ed25519 generator representative).
-spec basepoint() -> point().
basepoint() ->
  ecu_ed25519:scalar_mul_base_noclamp(1).

%% @doc Returns the prime order L of the ristretto255 group.
-spec order() -> pos_integer().
order() ->
  ?N.

%% @doc Constant-meaning equality of two ristretto255 group elements (RFC 9496 §4.3.3).
-spec eq(point(), point()) -> boolean().
eq({X1, Y1, _Z1, _T1}, {X2, Y2, _Z2, _T2}) ->
  LHS1 = (X1 * Y2) rem ?P,
  RHS1 = (Y1 * X2) rem ?P,
  LHS2 = (Y1 * Y2) rem ?P,
  RHS2 = (X1 * X2) rem ?P,
  LHS1 =:= RHS1 orelse LHS2 =:= RHS2.

%% ===================================================================
%% Group Arithmetic
%% ===================================================================

%% @doc Adds two ristretto255 group elements.
-spec add(point(), point()) -> point().
add(P1, P2) ->
  ecu_ed25519:p_add(P1, P2).

%% @doc Subtracts two ristretto255 group elements (P1 - P2).
-spec sub(point(), point()) -> point().
sub(P1, P2) ->
  ecu_ed25519:p_sub(P1, P2).

%% @doc Negates a ristretto255 group element.
-spec neg(point()) -> point().
neg({X, Y, Z, T}) ->
  {(?P - X) rem ?P, Y, Z, (?P - T) rem ?P}.

%% @doc Doubles a ristretto255 group element.
-spec double(point()) -> point().
double(P1) ->
  ecu_ed25519:p_dbl(P1).

%% @doc Multiplies a ristretto255 point by a scalar (integer or 32-byte little-endian).
-spec scalar_mul(scalar(), point()) -> point().
scalar_mul(<<S:256/little-unsigned-integer>>, P1) ->
  scalar_mul(S, P1);
scalar_mul(S, P1) when is_integer(S) ->
  RedS = ((S rem ?N) + ?N) rem ?N,
  ecu_ed25519:scalar_mul_noclamp(RedS, P1).

%% @doc Multiplies the ristretto255 basepoint by a scalar (integer or 32-byte little-endian).
-spec scalar_mul_base(scalar()) -> point().
scalar_mul_base(<<S:256/little-unsigned-integer>>) ->
  scalar_mul_base(S);
scalar_mul_base(S) when is_integer(S) ->
  RedS = ((S rem ?N) + ?N) rem ?N,
  ecu_ed25519:scalar_mul_base_noclamp(RedS).

%% @doc Computes sum(s_i * P_i) for a list of {Scalar, Point} pairs.
-spec multi_scalar_mul([{scalar(), point()}]) -> point().
multi_scalar_mul(Pairs) ->
  NormPairs = [
    begin
      SInt =
        case S of
          <<B:256/little-unsigned-integer>> -> B;
          I when is_integer(I) -> I
        end,
      {((SInt rem ?N) + ?N) rem ?N, Pt}
    end
   || {S, Pt} <- Pairs
  ],
  ecu_ed25519:multi_scalar_mul(NormPairs).

%% ===================================================================
%% RFC 9496 Encoding, Decoding & Mapping
%% ===================================================================

%% @doc Encodes a ristretto255 point into its canonical 32-byte representation (RFC 9496 §4.3.2).
-spec encode(point()) -> encoded().
encode({X, Y, Z, T}) ->
  U1 = (((Z + Y) rem ?P) * ((Z - Y + ?P) rem ?P)) rem ?P,
  U2 = (X * Y) rem ?P,
  {_, InvSqrt} = sqrt_ratio_m1(1, (U1 * ((U2 * U2) rem ?P)) rem ?P),
  Den1 = (InvSqrt * U1) rem ?P,
  Den2 = (InvSqrt * U2) rem ?P,
  ZInv = (((Den1 * Den2) rem ?P) * T) rem ?P,
  IX = (X * ?SQRT_M1) rem ?P,
  IY = (Y * ?SQRT_M1) rem ?P,
  EnchantedDenom = (Den1 * ?INVSQRT_A_MINUS_D) rem ?P,
  Rotate = is_negative((T * ZInv) rem ?P),
  {X1, Y1, Denom} =
    case Rotate of
      true -> {IY, IX, EnchantedDenom};
      false -> {X, Y, Den2}
    end,
  Y2 =
    case is_negative((X1 * ZInv) rem ?P) of
      true -> (?P - Y1) rem ?P;
      false -> Y1
    end,
  S0 = (((Z - Y2 + ?P) rem ?P) * Denom) rem ?P,
  S = ct_abs(S0),
  <<S:256/little-unsigned-integer>>.

%% @doc Decodes a canonical 32-byte ristretto255 encoding (RFC 9496 §4.3.1).
%% Rejects non-canonical field elements, negative values, and invalid curve points.
-spec decode(binary()) -> {ok, point()} | {error, invalid_encoding}.
decode(<<S:256/little-unsigned-integer>>) when S < ?P, (S band 1) =:= 0 ->
  SS = (S * S) rem ?P,
  U1 = (1 - SS + ?P) rem ?P,
  U2 = (1 + SS) rem ?P,
  U2Sq = (U2 * U2) rem ?P,
  %% v = -(D * u1^2) - u2^2 mod p
  DU1Sq = (?D * ((U1 * U1) rem ?P)) rem ?P,
  V = (?P - DU1Sq - U2Sq + 2 * ?P) rem ?P,
  case sqrt_ratio_m1(1, (V * U2Sq) rem ?P) of
    {false, _} ->
      {error, invalid_encoding};
    {true, InvSqrt} ->
      DenX = (InvSqrt * U2) rem ?P,
      DenY = (((InvSqrt * DenX) rem ?P) * V) rem ?P,
      X0 = (2 * S * DenX) rem ?P,
      X = ct_abs(X0),
      Y = (U1 * DenY) rem ?P,
      T = (X * Y) rem ?P,
      case is_negative(T) orelse Y =:= 0 of
        true -> {error, invalid_encoding};
        false -> {ok, {X, Y, 1, T}}
      end
  end;
decode(_) ->
  {error, invalid_encoding}.

%% @doc Maps 64 uniform bytes to a ristretto255 group element (RFC 9496 §4.3.4).
-spec from_uniform_bytes(<<_:512>>) -> point().
from_uniform_bytes(<<B0:32/binary, B1:32/binary>>) ->
  Mask255 = (1 bsl 255) - 1,
  R0 = (binary:decode_unsigned(B0, little) band Mask255) rem ?P,
  R1 = (binary:decode_unsigned(B1, little) band Mask255) rem ?P,
  add(elligator_map(R0), elligator_map(R1)).

%% @doc Hashes arbitrary bytes to a ristretto255 group element via SHA-512 + from_uniform_bytes.
-spec hash_from_bytes(iodata()) -> point().
hash_from_bytes(Msg) ->
  Hash = ecu_compat:hash(sha512, iolist_to_binary(Msg)),
  from_uniform_bytes(Hash).

%% ===================================================================
%% Internal Helpers (RFC 9496)
%% ===================================================================

-spec elligator_map(non_neg_integer()) -> point().
elligator_map(T) ->
  R = (?SQRT_M1 * ((T * T) rem ?P)) rem ?P,
  U = (((R + 1) rem ?P) * ?ONE_MINUS_D_SQ) rem ?P,
  C = ?P - 1,
  RD = (R * ?D) rem ?P,
  V = (((C - RD + ?P) rem ?P) * ((R + ?D) rem ?P)) rem ?P,
  {WasSquare, S0} = sqrt_ratio_m1(U, V),
  SPrime = (?P - ct_abs((S0 * T) rem ?P)) rem ?P,
  {S, C1} =
    case WasSquare of
      true -> {S0, C};
      false -> {SPrime, R}
    end,
  RMinus1 = (R - 1 + ?P) rem ?P,
  N = (((((C1 * RMinus1) rem ?P) * ?D_MINUS_ONE_SQ) rem ?P) - V + ?P) rem ?P,
  W0 = (2 * S * V) rem ?P,
  W1 = (N * ?SQRT_AD_MINUS_ONE) rem ?P,
  SS = (S * S) rem ?P,
  W2 = (1 - SS + ?P) rem ?P,
  W3 = (1 + SS) rem ?P,
  {
    (W0 * W3) rem ?P,
    (W2 * W1) rem ?P,
    (W1 * W3) rem ?P,
    (W0 * W2) rem ?P
  }.

-spec sqrt_ratio_m1(non_neg_integer(), non_neg_integer()) -> {boolean(), non_neg_integer()}.
sqrt_ratio_m1(U0, V0) ->
  U = U0 rem ?P,
  V = V0 rem ?P,
  V2 = (V * V) rem ?P,
  V3 = (V2 * V) rem ?P,
  V6 = (V3 * V3) rem ?P,
  V7 = (V6 * V) rem ?P,
  UV3 = (U * V3) rem ?P,
  UV7 = (U * V7) rem ?P,
  PowBin = ecu_compat:mod_pow(UV7, ?P_MINUS_5_OVER_8, ?P),
  Pow =
    case PowBin of
      Bin when is_binary(Bin) -> binary:decode_unsigned(Bin, big);
      error -> 0
    end,
  R0 = (UV3 * Pow) rem ?P,
  Check = (V * ((R0 * R0) rem ?P)) rem ?P,
  NegU = (?P - U) rem ?P,
  CorrectSign = Check =:= U,
  FlippedSign = Check =:= NegU,
  FlippedSignI = Check =:= ((NegU * ?SQRT_M1) rem ?P),
  R1 =
    case FlippedSign orelse FlippedSignI of
      true -> (R0 * ?SQRT_M1) rem ?P;
      false -> R0
    end,
  R2 = ct_abs(R1),
  {CorrectSign orelse FlippedSign, R2}.

-spec is_negative(non_neg_integer()) -> boolean().
is_negative(X) ->
  (X band 1) =:= 1.

-spec ct_abs(non_neg_integer()) -> non_neg_integer().
ct_abs(X) ->
  case (X band 1) =:= 1 of
    true -> (?P - X) rem ?P;
    false -> X
  end.

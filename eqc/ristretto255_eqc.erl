%%%-------------------------------------------------------------------
%%% @doc
%%% QuickCheck properties for ristretto255 (RFC 9496) in `ecu_ristretto255`.
%%%
%%% Includes differential checks against `ecu_ristretto255_nif`
%%% (`curve25519-dalek`) and negative properties for non-canonical encodings
%%% and 4-torsion coset equivalence.
%%% @end
%%%-------------------------------------------------------------------
-module(ristretto255_eqc).

-include_lib("eqc/include/eqc.hrl").

-compile([export_all, nowarn_export_all]).

%% ===================================================================
%% Generators
%% ===================================================================

gen_scalar_le() ->
  binary(32).

gen_scalar_int() ->
  choose(0, ecu_ristretto255:order() - 1).

gen_point() ->
  ?LET(B64, binary(64), ecu_ristretto255:from_uniform_bytes(B64)).

gen_invalid_encoding() ->
  P = ecu_ed25519:p(),
  oneof([
    %% Non-canonical field element >= p
    ?LET(K, choose(0, 1000), <<(P + K):256/little-unsigned-integer>>),
    %% High bit set (>= 2^255)
    ?LET(B31, binary(31), <<B31:31/binary, 16#80:8>>),
    %% Odd (negative) s
    ?LET({First, Rest}, {choose(0, 127), binary(31)}, <<((First * 2) + 1):8, Rest:31/binary>>),
    %% Wrong length
    binary(31),
    binary(33)
  ]).

%% ===================================================================
%% Properties
%% ===================================================================

prop_encode_decode_and_nif() ->
  ?FORALL(
    {S1, S2, B64, Msg},
    {gen_scalar_le(), gen_scalar_le(), binary(64), binary()},
    begin
      P1 = ecu_ristretto255:scalar_mul_base(S1),
      E1 = ecu_ristretto255:encode(P1),
      {ok, D1} = ecu_ristretto255:decode(E1),

      P2 = ecu_ristretto255:from_uniform_bytes(B64),
      E2 = ecu_ristretto255:encode(P2),

      P3 = ecu_ristretto255:hash_from_bytes(Msg),
      E3 = ecu_ristretto255:encode(P3),

      Sum = ecu_ristretto255:encode(ecu_ristretto255:add(P1, P2)),
      Mul = ecu_ristretto255:encode(ecu_ristretto255:scalar_mul(S2, P2)),

      ErlOk = ecu_ristretto255:eq(P1, D1),
      NifOk =
        case ecu_ristretto255_nif:is_available() of
          true ->
            E1 =:= ecu_ristretto255_nif:scalar_mul_base(S1) andalso
              E2 =:= ecu_ristretto255_nif:from_uniform_bytes(B64) andalso
              E3 =:= ecu_ristretto255_nif:hash_from_bytes(Msg) andalso
              Sum =:= ecu_ristretto255_nif:add(E1, E2) andalso
              Mul =:= ecu_ristretto255_nif:scalar_mul(S2, E2);
          false ->
            true
        end,
      ErlOk andalso NifOk
    end
  ).

prop_group_laws_and_torsion_invariance() ->
  Torsion8 = ecu_ed25519:decompress(
    <<16#26, 16#e8, 16#95, 16#8f, 16#c2, 16#b2, 16#27, 16#b0, 16#45, 16#c3, 16#f4, 16#89, 16#f2, 16#ef,
      16#98, 16#f0, 16#d5, 16#df, 16#ac, 16#05, 16#d3, 16#c6, 16#33, 16#39, 16#b1, 16#38, 16#02, 16#88,
      16#6d, 16#53, 16#fc, 16#85>>
  ),
  ?FORALL(
    {P1, P2, P3, A, B, TorsionIdx},
    {gen_point(), gen_point(), gen_point(), gen_scalar_int(), gen_scalar_int(), oneof([0, 2, 4, 6])},
    begin
      Id = ecu_ristretto255:identity(),
      Assoc = ecu_ristretto255:eq(
        ecu_ristretto255:add(ecu_ristretto255:add(P1, P2), P3),
        ecu_ristretto255:add(P1, ecu_ristretto255:add(P2, P3))
      ),
      IdLaw = ecu_ristretto255:eq(ecu_ristretto255:add(P1, Id), P1),
      InvLaw = ecu_ristretto255:eq(ecu_ristretto255:sub(P1, P1), Id),
      NegLaw = ecu_ristretto255:eq(ecu_ristretto255:add(P1, ecu_ristretto255:neg(P1)), Id),
      DblLaw = ecu_ristretto255:eq(ecu_ristretto255:double(P1), ecu_ristretto255:add(P1, P1)),
      DistLaw = ecu_ristretto255:eq(
        ecu_ristretto255:scalar_mul(A + B, P1),
        ecu_ristretto255:add(
          ecu_ristretto255:scalar_mul(A, P1), ecu_ristretto255:scalar_mul(B, P1)
        )
      ),
      Tk = ecu_ed25519:scalar_mul_noclamp(TorsionIdx, Torsion8),
      Shifted = ecu_ed25519:p_add(P1, Tk),
      TorsionOk =
        ecu_ristretto255:eq(P1, Shifted) andalso
          ecu_ristretto255:encode(P1) =:= ecu_ristretto255:encode(Shifted),
      Assoc andalso IdLaw andalso InvLaw andalso NegLaw andalso DblLaw andalso DistLaw andalso
        TorsionOk
    end
  ).

prop_reject_invalid_encodings() ->
  ?FORALL(
    Bad,
    gen_invalid_encoding(),
    begin
      ErlReject = ecu_ristretto255:decode(Bad) =:= {error, invalid_encoding},
      NifOk =
        case ecu_ristretto255_nif:is_available() andalso byte_size(Bad) =:= 32 of
          true -> not ecu_ristretto255_nif:decode_valid(Bad);
          false -> true
        end,
      ErlReject andalso NifOk
    end
  ).

prop_random_bytes_decode_matches_nif() ->
  ?FORALL(
    Bin,
    binary(32),
    case ecu_ristretto255_nif:is_available() of
      true ->
        ErlValid =
          case ecu_ristretto255:decode(Bin) of
            {ok, _} -> true;
            {error, invalid_encoding} -> false
          end,
        ErlValid =:= ecu_ristretto255_nif:decode_valid(Bin);
      false ->
        true
    end
  ).

prop_multi_scalar_mul() ->
  ?FORALL(
    Pairs,
    resize(5, list({gen_scalar_int(), gen_point()})),
    begin
      Msm = ecu_ristretto255:multi_scalar_mul(Pairs),
      Seq = lists:foldl(
        fun({S, P}, Acc) -> ecu_ristretto255:add(Acc, ecu_ristretto255:scalar_mul(S, P)) end,
        ecu_ristretto255:identity(),
        Pairs
      ),
      ecu_ristretto255:eq(Msm, Seq)
    end
  ).

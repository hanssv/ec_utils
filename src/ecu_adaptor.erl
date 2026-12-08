%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang BIP-340 Schnorr Adaptor Signatures (Scriptless Scripts).
%%%
%%% Implements one-time signature encryption under a secp256k1 encryption point
%%% Y = y * G: pre-signing (`pre_sign/3,4'), pre-signature verification
%%% (`pre_verify/4'), adaptor completion into a valid 64-byte BIP-340 Schnorr
%%% signature (`adapt/2'), and witness scalar extraction (`extract/3').
%%%
%%% Reference:
%%%   BIP-340: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_adaptor).

-typing([eqwalizer]).

-include("ecu_secp256k1.hrl").

-export([
  encryption_key/1,
  pre_sign/3,
  pre_sign/4,
  pre_verify/4,
  adapt/2,
  extract/3,
  encode_pre_sig/1,
  decode_pre_sig/1
]).

-type scalar32() :: <<_:256>>.
-type xonly_pubkey() :: <<_:256>>.
-type compressed_pubkey() :: <<_:264>>.
-type signature() :: <<_:512>>.
-type pre_sig() :: #{
  r := <<_:256>>,
  s_hat := <<_:256>>,
  needs_negation := boolean()
}.

-export_type([
  scalar32/0,
  xonly_pubkey/0,
  compressed_pubkey/0,
  signature/0,
  pre_sig/0
]).

%% ===================================================================
%% API Functions
%% ===================================================================

%% @doc Derives the 33-byte compressed encryption point Y = y * G from secret scalar y.
-spec encryption_key(scalar32()) -> {ok, compressed_pubkey()} | {error, atom()}.
encryption_key(<<Y:256/big-unsigned-integer>>) when Y > 0, Y < ?N ->
  Pt = ecu_secp256k1:scalar_mul_base(Y),
  {ok, ecu_secp256k1:compress(Pt)};
encryption_key(_) ->
  {error, invalid_scalar}.

%% @doc Creates a BIP-340 Schnorr adaptor pre-signature using fresh auxiliary randomness.
-spec pre_sign(scalar32(), compressed_pubkey(), iodata()) ->
  {ok, pre_sig()} | {error, atom()}.
pre_sign(SecretKey, EncryptionPK, Msg) ->
  AuxRand = ecu_compat:strong_rand_bytes(32),
  pre_sign(SecretKey, EncryptionPK, Msg, AuxRand).

%% @doc Creates a BIP-340 Schnorr adaptor pre-signature using explicit 32-byte AuxRand.
-spec pre_sign(scalar32(), compressed_pubkey(), iodata(), <<_:256>>) ->
  {ok, pre_sig()} | {error, atom()}.
pre_sign(<<D0:256/big-unsigned-integer>>, EncryptionPK, Msg, <<AuxRand:32/binary>>) when
  D0 > 0, D0 < ?N, is_binary(EncryptionPK)
->
  case parse_compressed_point(EncryptionPK) of
    {ok, YPt} ->
      {Px, Py} = ecu_secp256k1:scalar_mul_base(D0),
      D =
        case Py rem 2 of
          0 -> D0;
          1 -> ?N - D0
        end,
      XBin = <<Px:256/big-unsigned-integer>>,
      MsgBin = iolist_to_binary(Msg),
      AuxHash = ecu_schnorr:tagged_hash(<<"BIP0340/aux">>, AuxRand),
      T = ecu_compat:exor(<<D:256/big-unsigned-integer>>, AuxHash),
      NonceHash = ecu_schnorr:tagged_hash(
        <<"BIP0340/nonce">>,
        <<T:32/binary, XBin:32/binary, EncryptionPK:33/binary, MsgBin/binary>>
      ),
      <<R0Int:256/big-unsigned-integer>> = NonceHash,
      case R0Int rem ?N of
        0 ->
          {error, invalid_nonce};
        RInt ->
          RPrimePt = ecu_secp256k1:scalar_mul_base(RInt),
          case ecu_secp256k1:p_add(RPrimePt, YPt) of
            {0, 0} ->
              {error, point_at_infinity};
            {Rx, Ry} ->
              {REff, NeedsNegation} =
                case Ry rem 2 of
                  0 -> {RInt, false};
                  1 -> {?N - RInt, true}
                end,
              RxBin = <<Rx:256/big-unsigned-integer>>,
              <<C0:256/big-unsigned-integer>> = ecu_schnorr:tagged_hash(
                <<"BIP0340/challenge">>, <<RxBin:32/binary, XBin:32/binary, MsgBin/binary>>
              ),
              C = C0 rem ?N,
              SHat = (REff + C * D) rem ?N,
              {ok, #{
                r => RxBin,
                s_hat => <<SHat:256/big-unsigned-integer>>,
                needs_negation => NeedsNegation
              }}
          end
      end;
    {error, Reason} ->
      {error, Reason}
  end;
pre_sign(_, _, _, _) ->
  {error, invalid_argument}.

%% @doc Verifies an adaptor pre-signature without knowledge of the witness scalar y.
-spec pre_verify(xonly_pubkey(), compressed_pubkey(), iodata(), pre_sig()) -> boolean().
pre_verify(
  <<Px:256/big-unsigned-integer>> = PKXOnly,
  EncryptionPK,
  Msg,
  #{
    r := <<Rx:256/big-unsigned-integer>> = RxBin,
    s_hat := <<SHat:256/big-unsigned-integer>>,
    needs_negation := NeedsNegation
  }
) when Px < ?P, Rx < ?P, SHat < ?N, is_boolean(NeedsNegation), is_binary(EncryptionPK) ->
  try
    case
      {ecu_schnorr:lift_x(PKXOnly), ecu_schnorr:lift_x(RxBin), parse_compressed_point(EncryptionPK)}
    of
      {{ok, XPt}, {ok, RPt}, {ok, YPt}} ->
        RHat =
          case NeedsNegation of
            true -> ecu_secp256k1:p_add(RPt, YPt);
            false -> ecu_secp256k1:p_add(RPt, ecu_secp256k1:p_neg(YPt))
          end,
        MsgBin = iolist_to_binary(Msg),
        <<C0:256/big-unsigned-integer>> = ecu_schnorr:tagged_hash(
          <<"BIP0340/challenge">>, <<RxBin:32/binary, PKXOnly:32/binary, MsgBin/binary>>
        ),
        C = C0 rem ?N,
        NegC = (?N - C) rem ?N,
        ExpectedRHat = ecu_secp256k1:scalar_mul_dual(SHat, {?X, ?Y}, NegC, XPt),
        RHat =:= ExpectedRHat;
      _ ->
        false
    end
  catch
    _:_ -> false
  end;
pre_verify(_, _, _, _) ->
  false.

%% @doc Completes an adaptor pre-signature into a standard 64-byte BIP-340 signature using witness y.
-spec adapt(scalar32(), pre_sig()) -> {ok, signature()} | {error, atom()}.
adapt(
  <<Y:256/big-unsigned-integer>>,
  #{
    r := <<Rx:256/big-unsigned-integer>> = RxBin,
    s_hat := <<SHat:256/big-unsigned-integer>>,
    needs_negation := NeedsNegation
  }
) when Y > 0, Y < ?N, Rx < ?P, SHat < ?N, is_boolean(NeedsNegation) ->
  case ecu_schnorr:lift_x(RxBin) of
    {ok, _} ->
      YEff =
        case NeedsNegation of
          true -> ?N - Y;
          false -> Y
        end,
      S = (SHat + YEff) rem ?N,
      {ok, <<RxBin:32/binary, S:256/big-unsigned-integer>>};
    error ->
      {error, invalid_r}
  end;
adapt(_, _) ->
  {error, invalid_argument}.

%% @doc Extracts the witness scalar y from a pre-signature and its completed BIP-340 signature.
-spec extract(compressed_pubkey(), pre_sig(), signature()) ->
  {ok, scalar32()} | {error, atom()}.
extract(
  EncryptionPK,
  #{
    r := RxBin,
    s_hat := <<SHat:256/big-unsigned-integer>>,
    needs_negation := NeedsNegation
  },
  <<SigR:32/binary, SigS:256/big-unsigned-integer>>
) when
  is_binary(EncryptionPK),
  byte_size(RxBin) =:= 32,
  SHat < ?N,
  SigS < ?N,
  is_boolean(NeedsNegation)
->
  case {SigR =:= RxBin, parse_compressed_point(EncryptionPK)} of
    {true, {ok, YPt}} ->
      Y0 = (SigS - SHat + ?N) rem ?N,
      Y =
        case NeedsNegation of
          true -> (?N - Y0) rem ?N;
          false -> Y0
        end,
      case Y > 0 andalso ecu_secp256k1:scalar_mul_base(Y) =:= YPt of
        true -> {ok, <<Y:256/big-unsigned-integer>>};
        false -> {error, extraction_failed}
      end;
    {false, _} ->
      {error, r_mismatch};
    {_, {error, Reason}} ->
      {error, Reason}
  end;
extract(_, _, _) ->
  {error, invalid_argument}.

%% @doc Serializes a pre-signature into a 65-byte binary.
-spec encode_pre_sig(pre_sig()) -> <<_:520>>.
encode_pre_sig(#{r := <<R:32/binary>>, s_hat := <<SHat:32/binary>>, needs_negation := Neg}) when
  is_boolean(Neg)
->
  NegByte =
    case Neg of
      true -> 1;
      false -> 0
    end,
  <<R:32/binary, SHat:32/binary, NegByte:8>>.

%% @doc Deserializes a 65-byte pre-signature binary.
-spec decode_pre_sig(binary()) -> {ok, pre_sig()} | {error, atom()}.
decode_pre_sig(<<R:32/binary, SHat:256/big-unsigned-integer, NegByte:8>>) when
  SHat < ?N, (NegByte =:= 0 orelse NegByte =:= 1)
->
  case ecu_schnorr:lift_x(R) of
    {ok, _} ->
      {ok, #{
        r => R,
        s_hat => <<SHat:256/big-unsigned-integer>>,
        needs_negation => NegByte =:= 1
      }};
    error ->
      {error, invalid_r}
  end;
decode_pre_sig(_) ->
  {error, invalid_pre_sig}.

%% ===================================================================
%% Internal Helpers
%% ===================================================================

-spec parse_compressed_point(binary()) ->
  {ok, ecu_secp256k1:pt_affine()} | {error, atom()}.
parse_compressed_point(<<Prefix:8, _X:256>> = Bin) when Prefix =:= 2; Prefix =:= 3 ->
  try ecu_secp256k1:decompress(Bin) of
    {0, 0} ->
      {error, point_at_infinity};
    Pt ->
      case ecu_secp256k1:on_curve(Pt) of
        true -> {ok, Pt};
        false -> {error, invalid_pubkey}
      end
  catch
    _:_ -> {error, invalid_pubkey}
  end;
parse_compressed_point(_) ->
  {error, invalid_pubkey}.

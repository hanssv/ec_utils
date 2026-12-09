%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang RFC 8439 ChaCha20-Poly1305 AEAD implementation.
%%%
%%% Reference:
%%%   RFC 8439: https://datatracker.ietf.org/doc/html/rfc8439
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_chacha20_poly1305).

-typing([eqwalizer]).

-export([
  encrypt/4,
  decrypt/5,
  chacha20_block/3,
  chacha20_xor/4,
  poly1305/2,
  ct_eq/2
]).

-define(MASK32, 16#FFFFFFFF).
-define(POLY1305_P, ((1 bsl 130) - 5)).
-define(POLY1305_CLAMP, 16#0ffffffc0ffffffc0ffffffc0fffffff).

%% ===================================================================
%% AEAD API (RFC 8439 §2.8)
%% ===================================================================

%% @doc Encrypts Plaintext with 32-byte Key, 12-byte Nonce, and AAD.
-spec encrypt(<<_:256>>, <<_:96>>, binary(), binary()) -> {binary(), <<_:128>>}.
encrypt(Key, Nonce, Plaintext, AAD) when
  is_binary(Key),
  byte_size(Key) =:= 32,
  is_binary(Nonce),
  byte_size(Nonce) =:= 12,
  is_binary(Plaintext),
  is_binary(AAD)
->
  OTK = poly1305_key_gen(Key, Nonce),
  Ciphertext = chacha20_xor(Key, 1, Nonce, Plaintext),
  MacData = build_mac_data(AAD, Ciphertext),
  Tag = poly1305(OTK, MacData),
  {Ciphertext, Tag}.

%% @doc Decrypts Ciphertext and verifies 16-byte Tag in constant time.
-spec decrypt(<<_:256>>, <<_:96>>, binary(), binary(), <<_:128>>) ->
  {ok, binary()} | error.
decrypt(Key, Nonce, Ciphertext, AAD, Tag) when
  is_binary(Key),
  byte_size(Key) =:= 32,
  is_binary(Nonce),
  byte_size(Nonce) =:= 12,
  is_binary(Ciphertext),
  is_binary(AAD),
  is_binary(Tag),
  byte_size(Tag) =:= 16
->
  OTK = poly1305_key_gen(Key, Nonce),
  MacData = build_mac_data(AAD, Ciphertext),
  ExpectedTag = poly1305(OTK, MacData),
  case ct_eq(Tag, ExpectedTag) of
    true -> {ok, chacha20_xor(Key, 1, Nonce, Ciphertext)};
    false -> error
  end;
decrypt(_, _, _, _, _) ->
  error.

%% ===================================================================
%% ChaCha20 (RFC 8439 §2.3 - §2.4)
%% ===================================================================

%% @doc Computes one 64-byte ChaCha20 keystream block.
-spec chacha20_block(<<_:256>>, non_neg_integer(), <<_:96>>) -> <<_:512>>.
chacha20_block(
  <<K0:32/little, K1:32/little, K2:32/little, K3:32/little, K4:32/little, K5:32/little, K6:32/little,
    K7:32/little>>,
  Counter,
  <<N0:32/little, N1:32/little, N2:32/little>>
) ->
  C0 = 16#61707865,
  C1 = 16#3320646e,
  C2 = 16#79622d32,
  C3 = 16#6b206574,
  Cnt = Counter band ?MASK32,
  {S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15} = rounds(
    10, C0, C1, C2, C3, K0, K1, K2, K3, K4, K5, K6, K7, Cnt, N0, N1, N2
  ),
  <<
    ((S0 + C0) band ?MASK32):32/little,
    ((S1 + C1) band ?MASK32):32/little,
    ((S2 + C2) band ?MASK32):32/little,
    ((S3 + C3) band ?MASK32):32/little,
    ((S4 + K0) band ?MASK32):32/little,
    ((S5 + K1) band ?MASK32):32/little,
    ((S6 + K2) band ?MASK32):32/little,
    ((S7 + K3) band ?MASK32):32/little,
    ((S8 + K4) band ?MASK32):32/little,
    ((S9 + K5) band ?MASK32):32/little,
    ((S10 + K6) band ?MASK32):32/little,
    ((S11 + K7) band ?MASK32):32/little,
    ((S12 + Cnt) band ?MASK32):32/little,
    ((S13 + N0) band ?MASK32):32/little,
    ((S14 + N1) band ?MASK32):32/little,
    ((S15 + N2) band ?MASK32):32/little
  >>.

%% @doc XORs Data with the ChaCha20 keystream starting at Counter.
-spec chacha20_xor(<<_:256>>, non_neg_integer(), <<_:96>>, binary()) -> binary().
chacha20_xor(Key, Counter, Nonce, Data) ->
  chacha20_xor_loop(Key, Counter, Nonce, Data, []).

-spec chacha20_xor_loop(<<_:256>>, non_neg_integer(), <<_:96>>, binary(), [binary()]) -> binary().
chacha20_xor_loop(_Key, _Counter, _Nonce, <<>>, Acc) ->
  iolist_to_binary(lists:reverse(Acc));
chacha20_xor_loop(Key, Counter, Nonce, <<Block:64/binary, Rest/binary>>, Acc) ->
  Stream = chacha20_block(Key, Counter, Nonce),
  Xored = crypto_exor(Block, Stream),
  chacha20_xor_loop(Key, Counter + 1, Nonce, Rest, [Xored | Acc]);
chacha20_xor_loop(Key, Counter, Nonce, Tail, Acc) ->
  Len = byte_size(Tail),
  <<Stream:Len/binary, _/binary>> = chacha20_block(Key, Counter, Nonce),
  Xored = crypto_exor(Tail, Stream),
  iolist_to_binary(lists:reverse([Xored | Acc])).

-spec crypto_exor(binary(), binary()) -> binary().
crypto_exor(<<A:512>>, <<B:512>>) ->
  <<(A bxor B):512>>;
crypto_exor(A, B) ->
  Len = bit_size(A),
  <<AI:Len>> = A,
  <<BI:Len>> = B,
  <<(AI bxor BI):Len>>.

-spec rounds(
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer()
) ->
  {
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer(),
    non_neg_integer()
  }.
rounds(0, S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15) ->
  {S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15};
rounds(N, S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15) ->
  %% Column rounds
  {A0, A4, A8, A12} = qround(S0, S4, S8, S12),
  {A1, A5, A9, A13} = qround(S1, S5, S9, S13),
  {A2, A6, A10, A14} = qround(S2, S6, S10, S14),
  {A3, A7, A11, A15} = qround(S3, S7, S11, S15),
  %% Diagonal rounds
  {B0, B5, B10, B15} = qround(A0, A5, A10, A15),
  {B1, B6, B11, B12} = qround(A1, A6, A11, A12),
  {B2, B7, B8, B13} = qround(A2, A7, A8, A13),
  {B3, B4, B9, B14} = qround(A3, A4, A9, A14),
  rounds(N - 1, B0, B1, B2, B3, B4, B5, B6, B7, B8, B9, B10, B11, B12, B13, B14, B15).

-spec qround(non_neg_integer(), non_neg_integer(), non_neg_integer(), non_neg_integer()) ->
  {non_neg_integer(), non_neg_integer(), non_neg_integer(), non_neg_integer()}.
qround(A0, B0, C0, D0) ->
  A1 = (A0 + B0) band ?MASK32,
  D1 = rotl32(D0 bxor A1, 16),
  C1 = (C0 + D1) band ?MASK32,
  B1 = rotl32(B0 bxor C1, 12),
  A2 = (A1 + B1) band ?MASK32,
  D2 = rotl32(D1 bxor A2, 8),
  C2 = (C1 + D2) band ?MASK32,
  B2 = rotl32(B1 bxor C2, 7),
  {A2, B2, C2, D2}.

-spec rotl32(non_neg_integer(), pos_integer()) -> non_neg_integer().
rotl32(X, N) ->
  ((X bsl N) bor (X bsr (32 - N))) band ?MASK32.

%% ===================================================================
%% Poly1305 (RFC 8439 §2.5 - §2.6)
%% ===================================================================

-spec poly1305_key_gen(<<_:256>>, <<_:96>>) -> <<_:256>>.
poly1305_key_gen(Key, Nonce) ->
  <<OTK:32/binary, _/binary>> = chacha20_block(Key, 0, Nonce),
  OTK.

%% @doc Computes the 16-byte Poly1305 tag using a 32-byte one-time key.
-spec poly1305(<<_:256>>, binary()) -> <<_:128>>.
poly1305(<<R0:128/little-unsigned-integer, S:128/little-unsigned-integer>>, Msg) ->
  R = R0 band ?POLY1305_CLAMP,
  Acc = poly1305_loop(Msg, R, 0),
  TagInt = (Acc + S) band ((1 bsl 128) - 1),
  <<TagInt:128/little-unsigned-integer>>.

-spec poly1305_loop(binary(), non_neg_integer(), non_neg_integer()) -> non_neg_integer().
poly1305_loop(<<>>, _R, Acc) ->
  Acc;
poly1305_loop(<<Chunk:16/binary, Rest/binary>>, R, Acc) ->
  N = binary:decode_unsigned(<<Chunk/binary, 1:8>>, little),
  NewAcc = ((Acc + N) * R) rem ?POLY1305_P,
  poly1305_loop(Rest, R, NewAcc);
poly1305_loop(Tail, R, Acc) ->
  N = binary:decode_unsigned(<<Tail/binary, 1:8>>, little),
  ((Acc + N) * R) rem ?POLY1305_P.

-spec build_mac_data(binary(), binary()) -> binary().
build_mac_data(AAD, Ciphertext) ->
  Pad1 = pad16(byte_size(AAD)),
  Pad2 = pad16(byte_size(Ciphertext)),
  <<
    AAD/binary,
    Pad1/binary,
    Ciphertext/binary,
    Pad2/binary,
    (byte_size(AAD)):64/little-unsigned-integer,
    (byte_size(Ciphertext)):64/little-unsigned-integer
  >>.

-spec pad16(non_neg_integer()) -> binary().
pad16(Len) ->
  case Len rem 16 of
    0 -> <<>>;
    R -> binary:copy(<<0>>, 16 - R)
  end.

%% @doc Compares two binaries in constant time.
-spec ct_eq(binary(), binary()) -> boolean().
ct_eq(A, B) when byte_size(A) =:= byte_size(B) ->
  ct_eq_loop(A, B, 0) =:= 0;
ct_eq(_, _) ->
  false.

-spec ct_eq_loop(binary(), binary(), non_neg_integer()) -> non_neg_integer().
ct_eq_loop(<<>>, <<>>, Acc) ->
  Acc;
ct_eq_loop(<<X:8, R1/binary>>, <<Y:8, R2/binary>>, Acc) ->
  ct_eq_loop(R1, R2, Acc bor (X bxor Y)).

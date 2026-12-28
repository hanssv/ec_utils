%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang AES-128-GCM and AES-256-GCM (FIPS 197 + NIST SP 800-38D).
%%%
%%% Provides authenticated encryption with associated data (AEAD) with
%%% zero external C/NIF dependencies:
%%%   - AES-128-GCM (16-byte key, 10 rounds)
%%%   - AES-256-GCM (32-byte key, 14 rounds)
%%%   - Standard 96-bit (12-byte) IV fast path and general SP 800-38D IVs
%%%   - 4-bit Shoup precomputation table for GF(2^128) GHASH
%%%   - 32-bit BEAM smallint representation throughout AES, GCTR, and GHASH
%%%   - Constant-time 128-bit authentication tag verification
%%%
%%% Reference:
%%%   FIPS 197: https://doi.org/10.6028/NIST.FIPS.197
%%%   NIST SP 800-38D: https://doi.org/10.6028/NIST.SP.800-38D
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_aes_gcm).

-typing([eqwalizer]).

-export([
  encrypt/4,
  decrypt/5
]).

-type key() :: <<_:128>> | <<_:256>>.
-type tag() :: <<_:128>>.
-type block4() :: {non_neg_integer(), non_neg_integer(), non_neg_integer(), non_neg_integer()}.
-type aes_tables() :: {tuple(), tuple(), tuple(), tuple(), tuple()}.

-export_type([key/0, tag/0]).

-define(TABLES_KEY, {?MODULE, aes_tables}).
-define(GHASH_R0, 16#E1000000).
-define(MASK32, 16#FFFFFFFF).

%% ===================================================================
%% Public API
%% ===================================================================

%% @doc Encrypts Plaintext with Key (16 or 32 bytes), IV (> 0 bytes), and AAD.
%% Returns `{Ciphertext, Tag}' where Tag is 16 bytes.
-spec encrypt(key(), binary(), binary(), binary()) -> {binary(), tag()}.
encrypt(Key, IV, Plaintext, AAD) when
  (byte_size(Key) =:= 16 orelse byte_size(Key) =:= 32),
  is_binary(IV),
  byte_size(IV) > 0,
  is_binary(Plaintext),
  is_binary(AAD)
->
  Tables = get_tables(),
  RoundKeys = expand_key(Key, Tables),
  H = aes_encrypt_block4({0, 0, 0, 0}, RoundKeys, Tables),
  HTable = ghash_table(H),
  J0 = compute_j0(HTable, IV),
  ICB = inc32(J0),
  Ciphertext = gctr(RoundKeys, Tables, ICB, Plaintext),
  Tag = compute_tag(RoundKeys, Tables, HTable, J0, AAD, Ciphertext),
  {Ciphertext, Tag};
encrypt(_, _, _, _) ->
  error(badarg).

%% @doc Decrypts Ciphertext with Key, IV, AAD, and 16-byte Tag.
%% Returns `{ok, Plaintext}' if the tag verifies, or `error' otherwise.
-spec decrypt(key(), binary(), binary(), binary(), tag()) -> {ok, binary()} | error.
decrypt(Key, IV, Ciphertext, AAD, Tag) when
  (byte_size(Key) =:= 16 orelse byte_size(Key) =:= 32),
  is_binary(IV),
  byte_size(IV) > 0,
  is_binary(Ciphertext),
  is_binary(AAD),
  is_binary(Tag),
  byte_size(Tag) =:= 16
->
  Tables = get_tables(),
  RoundKeys = expand_key(Key, Tables),
  H = aes_encrypt_block4({0, 0, 0, 0}, RoundKeys, Tables),
  HTable = ghash_table(H),
  J0 = compute_j0(HTable, IV),
  ExpectedTag = compute_tag(RoundKeys, Tables, HTable, J0, AAD, Ciphertext),
  case subtle_eq(Tag, ExpectedTag) of
    true ->
      ICB = inc32(J0),
      Plaintext = gctr(RoundKeys, Tables, ICB, Ciphertext),
      {ok, Plaintext};
    false ->
      error
  end;
decrypt(_, _, _, _, _) ->
  error.

%% ===================================================================
%% GCM Core (SP 800-38D)
%% ===================================================================

-spec compute_j0(tuple(), binary()) -> block4().
compute_j0(_HTable, <<W0:32, W1:32, W2:32>>) ->
  {W0, W1, W2, 1};
compute_j0(HTable, IV) ->
  LenBits = byte_size(IV) * 8,
  PadBits = ((16 - (byte_size(IV) rem 16)) rem 16) * 8,
  ghash_blocks(HTable, <<IV/binary, 0:PadBits, 0:64, LenBits:64/big>>, {0, 0, 0, 0}).

-spec inc32(block4()) -> block4().
inc32({W0, W1, W2, W3}) ->
  {W0, W1, W2, (W3 + 1) band ?MASK32}.

-spec gctr(tuple(), aes_tables(), block4(), binary()) -> binary().
gctr(RoundKeys, Tables, ICB, Data) ->
  iolist_to_binary(gctr_loop(RoundKeys, Tables, ICB, Data, [])).

-spec gctr_loop(tuple(), aes_tables(), block4(), binary(), [binary()]) -> [binary()].
gctr_loop(_RoundKeys, _Tables, _Ctr, <<>>, Acc) ->
  lists:reverse(Acc);
gctr_loop(RoundKeys, Tables, Ctr, <<B0:32, B1:32, B2:32, B3:32, Rest/binary>>, Acc) ->
  {O0, O1, O2, O3} = aes_encrypt_block4(Ctr, RoundKeys, Tables),
  Out = <<(B0 bxor O0):32, (B1 bxor O1):32, (B2 bxor O2):32, (B3 bxor O3):32>>,
  gctr_loop(RoundKeys, Tables, inc32(Ctr), Rest, [Out | Acc]);
gctr_loop(RoundKeys, Tables, Ctr, Partial, Acc) ->
  Len = byte_size(Partial),
  {O0, O1, O2, O3} = aes_encrypt_block4(Ctr, RoundKeys, Tables),
  KS = <<O0:32, O1:32, O2:32, O3:32>>,
  <<KSPrefix:Len/binary, _/binary>> = KS,
  Out = xor_bin(Partial, KSPrefix),
  lists:reverse([Out | Acc]).

-spec compute_tag(tuple(), aes_tables(), tuple(), block4(), binary(), binary()) -> tag().
compute_tag(RoundKeys, Tables, HTable, J0, AAD, Ciphertext) ->
  AADBits = byte_size(AAD) * 8,
  CTBits = byte_size(Ciphertext) * 8,
  Y1 = ghash_padded(HTable, AAD, {0, 0, 0, 0}),
  Y2 = ghash_padded(HTable, Ciphertext, Y1),
  {S0, S1, S2, S3} = ghash_blocks(HTable, <<AADBits:64/big, CTBits:64/big>>, Y2),
  {E0, E1, E2, E3} = aes_encrypt_block4(J0, RoundKeys, Tables),
  <<(E0 bxor S0):32, (E1 bxor S1):32, (E2 bxor S2):32, (E3 bxor S3):32>>.

-spec ghash_padded(tuple(), binary(), block4()) -> block4().
ghash_padded(_HTable, <<>>, Y) ->
  Y;
ghash_padded(HTable, Bin, Y) ->
  case byte_size(Bin) rem 16 of
    0 ->
      ghash_blocks(HTable, Bin, Y);
    Rem ->
      PadBits = (16 - Rem) * 8,
      ghash_blocks(HTable, <<Bin/binary, 0:PadBits>>, Y)
  end.

-spec xor_bin(binary(), binary()) -> binary().
xor_bin(A, B) ->
  Bits = byte_size(A) * 8,
  <<IA:Bits>> = A,
  <<IB:Bits>> = B,
  <<(IA bxor IB):Bits>>.

%% ===================================================================
%% GF(2^128) GHASH with 4-bit Precomputed Table (4 x 32-bit smallints)
%% ===================================================================

-spec ghash_table(block4()) -> tuple().
ghash_table(H1) ->
  H2 = gf_mul_x(H1),
  H4 = gf_mul_x(H2),
  H8 = gf_mul_x(H4),
  list_to_tuple([
    begin
      V0 =
        case I band 8 of
          0 -> {0, 0, 0, 0};
          _ -> H1
        end,
      V1 =
        case I band 4 of
          0 -> V0;
          _ -> xor4(V0, H2)
        end,
      V2 =
        case I band 2 of
          0 -> V1;
          _ -> xor4(V1, H4)
        end,
      case I band 1 of
        0 -> V2;
        _ -> xor4(V2, H8)
      end
    end
   || I <- lists:seq(0, 15)
  ]).

-spec xor4(block4(), block4()) -> block4().
xor4({A0, A1, A2, A3}, {B0, B1, B2, B3}) ->
  {A0 bxor B0, A1 bxor B1, A2 bxor B2, A3 bxor B3}.

-spec gf_mul_x(block4()) -> block4().
gf_mul_x({W0, W1, W2, W3}) ->
  R =
    case W3 band 1 of
      0 -> 0;
      1 -> ?GHASH_R0
    end,
  {
    ((W0 bsr 1) bxor R),
    (((W0 band 1) bsl 31) bor (W1 bsr 1)),
    (((W1 band 1) bsl 31) bor (W2 bsr 1)),
    (((W2 band 1) bsl 31) bor (W3 bsr 1))
  }.

-spec ghash_blocks(tuple(), binary(), block4()) -> block4().
ghash_blocks(_HTable, <<>>, Y) ->
  Y;
ghash_blocks(HTable, <<B0:32, B1:32, B2:32, B3:32, Rest/binary>>, {Y0, Y1, Y2, Y3}) ->
  NewY = gf_mul_table(Y0 bxor B0, Y1 bxor B1, Y2 bxor B2, Y3 bxor B3, HTable),
  ghash_blocks(HTable, Rest, NewY).

-spec gf_mul_table(
  non_neg_integer(), non_neg_integer(), non_neg_integer(), non_neg_integer(), tuple()
) -> block4().
gf_mul_table(X0, X1, X2, X3, HTable) ->
  Acc0 = gf_mul_word(X3, HTable, {0, 0, 0, 0}),
  Acc1 = gf_mul_word(X2, HTable, Acc0),
  Acc2 = gf_mul_word(X1, HTable, Acc1),
  gf_mul_word(X0, HTable, Acc2).

-spec gf_mul_word(non_neg_integer(), tuple(), block4()) -> block4().
gf_mul_word(W, HTable, Acc) ->
  gf_mul_nib8(W, HTable, 8, Acc).

-spec gf_mul_nib8(non_neg_integer(), tuple(), non_neg_integer(), block4()) -> block4().
gf_mul_nib8(_W, _HTable, 0, Z) ->
  Z;
gf_mul_nib8(W, HTable, N, {Z0, Z1, Z2, Z3}) ->
  Red = red4(Z3 band 15),
  NZ0 = (Z0 bsr 4) bxor Red,
  NZ1 = ((Z0 band 15) bsl 28) bor (Z1 bsr 4),
  NZ2 = ((Z1 band 15) bsl 28) bor (Z2 bsr 4),
  NZ3 = ((Z2 band 15) bsl 28) bor (Z3 bsr 4),
  {H0, H1, H2, H3} =
    case element((W band 15) + 1, HTable) of
      {A0, A1, A2, A3} when
        is_integer(A0), is_integer(A1), is_integer(A2), is_integer(A3)
      ->
        {A0, A1, A2, A3}
    end,
  gf_mul_nib8(
    W bsr 4,
    HTable,
    N - 1,
    {NZ0 bxor H0, NZ1 bxor H1, NZ2 bxor H2, NZ3 bxor H3}
  ).

-spec red4(non_neg_integer()) -> non_neg_integer().
red4(0) -> 16#00000000;
red4(1) -> 16#1C200000;
red4(2) -> 16#38400000;
red4(3) -> 16#24600000;
red4(4) -> 16#70800000;
red4(5) -> 16#6CA00000;
red4(6) -> 16#48C00000;
red4(7) -> 16#54E00000;
red4(8) -> 16#E1000000;
red4(9) -> 16#FD200000;
red4(10) -> 16#D9400000;
red4(11) -> 16#C5600000;
red4(12) -> 16#91800000;
red4(13) -> 16#8DA00000;
red4(14) -> 16#A9C00000;
red4(15) -> 16#B5E00000.

%% ===================================================================
%% FIPS 197 AES-128 / AES-256 Block Cipher (T-tables)
%% ===================================================================

-spec get_tables() -> {tuple(), tuple(), tuple(), tuple(), tuple()}.
get_tables() ->
  case persistent_term:get(?TABLES_KEY, undefined) of
    undefined ->
      Sbox = sbox_tuple(),
      Te0 = list_to_tuple([
        begin
          S =
            case element(I + 1, Sbox) of
              V when is_integer(V) -> V
            end,
          S2 = xtime(S),
          S3 = S2 bxor S,
          (S2 bsl 24) bor (S bsl 16) bor (S bsl 8) bor S3
        end
       || I <- lists:seq(0, 255)
      ]),
      Te1 = list_to_tuple([
        begin
          V =
            case element(I + 1, Te0) of
              X when is_integer(X) -> X
            end,
          ((V bsr 8) bor ((V band 16#FF) bsl 24)) band ?MASK32
        end
       || I <- lists:seq(0, 255)
      ]),
      Te2 = list_to_tuple([
        begin
          V =
            case element(I + 1, Te0) of
              X when is_integer(X) -> X
            end,
          ((V bsr 16) bor ((V band 16#FFFF) bsl 16)) band ?MASK32
        end
       || I <- lists:seq(0, 255)
      ]),
      Te3 = list_to_tuple([
        begin
          V =
            case element(I + 1, Te0) of
              X when is_integer(X) -> X
            end,
          ((V bsr 24) bor ((V band 16#FFFFFF) bsl 8)) band ?MASK32
        end
       || I <- lists:seq(0, 255)
      ]),
      Tables = {Sbox, Te0, Te1, Te2, Te3},
      persistent_term:put(?TABLES_KEY, Tables),
      Tables;
    Tables ->
      Tables
  end.

-spec xtime(non_neg_integer()) -> non_neg_integer().
xtime(B) ->
  case (B band 16#80) of
    0 -> (B bsl 1) band 16#FF;
    _ -> ((B bsl 1) bxor 16#1B) band 16#FF
  end.

-spec expand_key(key(), {tuple(), tuple(), tuple(), tuple(), tuple()}) -> tuple().
expand_key(Key, {Sbox, _, _, _, _}) ->
  Nk = byte_size(Key) div 4,
  Nr = Nk + 6,
  TotalWords = 4 * (Nr + 1),
  InitWords = [W || <<W:32/big-unsigned-integer>> <= Key],
  Words = expand_key_loop(Nk, Nk, TotalWords, Sbox, lists:reverse(InitWords)),
  group_round_keys(Words, []).

-spec expand_key_loop(
  non_neg_integer(), pos_integer(), pos_integer(), tuple(), [non_neg_integer()]
) -> [non_neg_integer()].
expand_key_loop(I, _Nk, TotalWords, _Sbox, RevAcc) when I >= TotalWords ->
  lists:reverse(RevAcc);
expand_key_loop(I, Nk, TotalWords, Sbox, RevAcc) ->
  Prev = hd(RevAcc),
  PrevNk = lists:nth(Nk, RevAcc),
  Temp =
    case I rem Nk of
      0 ->
        sub_word(rot_word(Prev), Sbox) bxor rcon(I div Nk);
      4 when Nk =:= 8 ->
        sub_word(Prev, Sbox);
      _ ->
        Prev
    end,
  NextW = (PrevNk bxor Temp) band ?MASK32,
  expand_key_loop(I + 1, Nk, TotalWords, Sbox, [NextW | RevAcc]).

-spec rot_word(non_neg_integer()) -> non_neg_integer().
rot_word(W) ->
  ((W bsl 8) bor (W bsr 24)) band ?MASK32.

-spec sub_word(non_neg_integer(), tuple()) -> non_neg_integer().
sub_word(W, Sbox) ->
  B0 = sbox_at(Sbox, (W bsr 24) band 16#FF),
  B1 = sbox_at(Sbox, (W bsr 16) band 16#FF),
  B2 = sbox_at(Sbox, (W bsr 8) band 16#FF),
  B3 = sbox_at(Sbox, W band 16#FF),
  (B0 bsl 24) bor (B1 bsl 16) bor (B2 bsl 8) bor B3.

-spec sbox_at(tuple(), non_neg_integer()) -> non_neg_integer().
sbox_at(T, Idx) ->
  case element(Idx + 1, T) of
    V when is_integer(V) -> V
  end.

-spec group_round_keys([non_neg_integer()], [block4()]) -> tuple().
group_round_keys([], Acc) ->
  list_to_tuple(lists:reverse(Acc));
group_round_keys([W0, W1, W2, W3 | Rest], Acc) ->
  group_round_keys(Rest, [{W0, W1, W2, W3} | Acc]).

-spec aes_encrypt_block4(block4(), tuple(), {tuple(), tuple(), tuple(), tuple(), tuple()}) ->
  block4().
aes_encrypt_block4({B0, B1, B2, B3}, RoundKeys, {Sbox, Te0, Te1, Te2, Te3}) ->
  {K0, K1, K2, K3} =
    case element(1, RoundKeys) of
      {A0, A1, A2, A3} when
        is_integer(A0), is_integer(A1), is_integer(A2), is_integer(A3)
      ->
        {A0, A1, A2, A3}
    end,
  S0 = B0 bxor K0,
  S1 = B1 bxor K1,
  S2 = B2 bxor K2,
  S3 = B3 bxor K3,
  NumKeys = tuple_size(RoundKeys),
  {F0, F1, F2, F3} = aes_rounds(2, NumKeys - 1, S0, S1, S2, S3, RoundKeys, Te0, Te1, Te2, Te3),
  {L0, L1, L2, L3} =
    case element(NumKeys, RoundKeys) of
      {C0, C1, C2, C3} when
        is_integer(C0), is_integer(C1), is_integer(C2), is_integer(C3)
      ->
        {C0, C1, C2, C3}
    end,
  O0 =
    ((sbox_at(Sbox, (F0 bsr 24) band 16#FF) bsl 24) bor
      (sbox_at(Sbox, (F1 bsr 16) band 16#FF) bsl 16) bor
      (sbox_at(Sbox, (F2 bsr 8) band 16#FF) bsl 8) bor
      sbox_at(Sbox, F3 band 16#FF)) bxor L0,
  O1 =
    ((sbox_at(Sbox, (F1 bsr 24) band 16#FF) bsl 24) bor
      (sbox_at(Sbox, (F2 bsr 16) band 16#FF) bsl 16) bor
      (sbox_at(Sbox, (F3 bsr 8) band 16#FF) bsl 8) bor
      sbox_at(Sbox, F0 band 16#FF)) bxor L1,
  O2 =
    ((sbox_at(Sbox, (F2 bsr 24) band 16#FF) bsl 24) bor
      (sbox_at(Sbox, (F3 bsr 16) band 16#FF) bsl 16) bor
      (sbox_at(Sbox, (F0 bsr 8) band 16#FF) bsl 8) bor
      sbox_at(Sbox, F1 band 16#FF)) bxor L2,
  O3 =
    ((sbox_at(Sbox, (F3 bsr 24) band 16#FF) bsl 24) bor
      (sbox_at(Sbox, (F0 bsr 16) band 16#FF) bsl 16) bor
      (sbox_at(Sbox, (F1 bsr 8) band 16#FF) bsl 8) bor
      sbox_at(Sbox, F2 band 16#FF)) bxor L3,
  {O0, O1, O2, O3}.

-spec aes_rounds(
  pos_integer(),
  pos_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  non_neg_integer(),
  tuple(),
  tuple(),
  tuple(),
  tuple(),
  tuple()
) -> block4().
aes_rounds(R, Max, S0, S1, S2, S3, _RoundKeys, _Te0, _Te1, _Te2, _Te3) when R > Max ->
  {S0, S1, S2, S3};
aes_rounds(R, Max, S0, S1, S2, S3, RoundKeys, Te0, Te1, Te2, Te3) ->
  {K0, K1, K2, K3} =
    case element(R, RoundKeys) of
      {A0, A1, A2, A3} when
        is_integer(A0), is_integer(A1), is_integer(A2), is_integer(A3)
      ->
        {A0, A1, A2, A3}
    end,
  T0 =
    sbox_at(Te0, (S0 bsr 24) band 16#FF) bxor
      sbox_at(Te1, (S1 bsr 16) band 16#FF) bxor
      sbox_at(Te2, (S2 bsr 8) band 16#FF) bxor
      sbox_at(Te3, S3 band 16#FF) bxor K0,
  T1 =
    sbox_at(Te0, (S1 bsr 24) band 16#FF) bxor
      sbox_at(Te1, (S2 bsr 16) band 16#FF) bxor
      sbox_at(Te2, (S3 bsr 8) band 16#FF) bxor
      sbox_at(Te3, S0 band 16#FF) bxor K1,
  T2 =
    sbox_at(Te0, (S2 bsr 24) band 16#FF) bxor
      sbox_at(Te1, (S3 bsr 16) band 16#FF) bxor
      sbox_at(Te2, (S0 bsr 8) band 16#FF) bxor
      sbox_at(Te3, S1 band 16#FF) bxor K2,
  T3 =
    sbox_at(Te0, (S3 bsr 24) band 16#FF) bxor
      sbox_at(Te1, (S0 bsr 16) band 16#FF) bxor
      sbox_at(Te2, (S1 bsr 8) band 16#FF) bxor
      sbox_at(Te3, S2 band 16#FF) bxor K3,
  aes_rounds(R + 1, Max, T0, T1, T2, T3, RoundKeys, Te0, Te1, Te2, Te3).

-spec rcon(pos_integer()) -> non_neg_integer().
rcon(1) -> 16#01000000;
rcon(2) -> 16#02000000;
rcon(3) -> 16#04000000;
rcon(4) -> 16#08000000;
rcon(5) -> 16#10000000;
rcon(6) -> 16#20000000;
rcon(7) -> 16#40000000;
rcon(8) -> 16#80000000;
rcon(9) -> 16#1B000000;
rcon(10) -> 16#36000000.

-spec subtle_eq(binary(), binary()) -> boolean().
subtle_eq(A, B) when byte_size(A) =:= byte_size(B) ->
  subtle_eq_loop(A, B, 0) =:= 0;
subtle_eq(_, _) ->
  false.

-spec subtle_eq_loop(binary(), binary(), non_neg_integer()) -> non_neg_integer().
subtle_eq_loop(<<>>, <<>>, Acc) ->
  Acc;
subtle_eq_loop(<<X:8, RestA/binary>>, <<Y:8, RestB/binary>>, Acc) ->
  subtle_eq_loop(RestA, RestB, Acc bor (X bxor Y)).

-spec sbox_tuple() -> tuple().
sbox_tuple() ->
  {
    16#63,
    16#7C,
    16#77,
    16#7B,
    16#F2,
    16#6B,
    16#6F,
    16#C5,
    16#30,
    16#01,
    16#67,
    16#2B,
    16#FE,
    16#D7,
    16#AB,
    16#76,
    16#CA,
    16#82,
    16#C9,
    16#7D,
    16#FA,
    16#59,
    16#47,
    16#F0,
    16#AD,
    16#D4,
    16#A2,
    16#AF,
    16#9C,
    16#A4,
    16#72,
    16#C0,
    16#B7,
    16#FD,
    16#93,
    16#26,
    16#36,
    16#3F,
    16#F7,
    16#CC,
    16#34,
    16#A5,
    16#E5,
    16#F1,
    16#71,
    16#D8,
    16#31,
    16#15,
    16#04,
    16#C7,
    16#23,
    16#C3,
    16#18,
    16#96,
    16#05,
    16#9A,
    16#07,
    16#12,
    16#80,
    16#E2,
    16#EB,
    16#27,
    16#B2,
    16#75,
    16#09,
    16#83,
    16#2C,
    16#1A,
    16#1B,
    16#6E,
    16#5A,
    16#A0,
    16#52,
    16#3B,
    16#D6,
    16#B3,
    16#29,
    16#E3,
    16#2F,
    16#84,
    16#53,
    16#D1,
    16#00,
    16#ED,
    16#20,
    16#FC,
    16#B1,
    16#5B,
    16#6A,
    16#CB,
    16#BE,
    16#39,
    16#4A,
    16#4C,
    16#58,
    16#CF,
    16#D0,
    16#EF,
    16#AA,
    16#FB,
    16#43,
    16#4D,
    16#33,
    16#85,
    16#45,
    16#F9,
    16#02,
    16#7F,
    16#50,
    16#3C,
    16#9F,
    16#A8,
    16#51,
    16#A3,
    16#40,
    16#8F,
    16#92,
    16#9D,
    16#38,
    16#F5,
    16#BC,
    16#B6,
    16#DA,
    16#21,
    16#10,
    16#FF,
    16#F3,
    16#D2,
    16#CD,
    16#0C,
    16#13,
    16#EC,
    16#5F,
    16#97,
    16#44,
    16#17,
    16#C4,
    16#A7,
    16#7E,
    16#3D,
    16#64,
    16#5D,
    16#19,
    16#73,
    16#60,
    16#81,
    16#4F,
    16#DC,
    16#22,
    16#2A,
    16#90,
    16#88,
    16#46,
    16#EE,
    16#B8,
    16#14,
    16#DE,
    16#5E,
    16#0B,
    16#DB,
    16#E0,
    16#32,
    16#3A,
    16#0A,
    16#49,
    16#06,
    16#24,
    16#5C,
    16#C2,
    16#D3,
    16#AC,
    16#62,
    16#91,
    16#95,
    16#E4,
    16#79,
    16#E7,
    16#C8,
    16#37,
    16#6D,
    16#8D,
    16#D5,
    16#4E,
    16#A9,
    16#6C,
    16#56,
    16#F4,
    16#EA,
    16#65,
    16#7A,
    16#AE,
    16#08,
    16#BA,
    16#78,
    16#25,
    16#2E,
    16#1C,
    16#A6,
    16#B4,
    16#C6,
    16#E8,
    16#DD,
    16#74,
    16#1F,
    16#4B,
    16#BD,
    16#8B,
    16#8A,
    16#70,
    16#3E,
    16#B5,
    16#66,
    16#48,
    16#03,
    16#F6,
    16#0E,
    16#61,
    16#35,
    16#57,
    16#B9,
    16#86,
    16#C1,
    16#1D,
    16#9E,
    16#E1,
    16#F8,
    16#98,
    16#11,
    16#69,
    16#D9,
    16#8E,
    16#94,
    16#9B,
    16#1E,
    16#87,
    16#E9,
    16#CE,
    16#55,
    16#28,
    16#DF,
    16#8C,
    16#A1,
    16#89,
    16#0D,
    16#BF,
    16#E6,
    16#42,
    16#68,
    16#41,
    16#99,
    16#2D,
    16#0F,
    16#B0,
    16#54,
    16#BB,
    16#16
  }.

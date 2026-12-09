%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang `age' v1 file encryption (`age-encryption.org/v1').
%%%
%%% Implements X25519 recipient/identity Bech32 key encoding (`age1...' and
%%% `AGE-SECRET-KEY-1...'), X25519 file-key wrapping stanzas, HKDF-SHA256 /
%%% HMAC-SHA256 header authentication, and 64 KiB chunked STREAM ChaCha20-Poly1305
%%% payload encryption/decryption.
%%%
%%% Reference:
%%%   age specification: https://age-encryption.org/v1
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_age).

-typing([eqwalizer]).

-export([
  generate_x25519/0,
  keypair_from_secret/1,
  encode_recipient/1,
  decode_recipient/1,
  encode_identity/1,
  decode_identity/1,
  generate_pq/0,
  pq_keypair_from_secret/1,
  encode_pq_recipient/1,
  decode_pq_recipient/1,
  encode_pq_identity/1,
  decode_pq_identity/1,
  encrypt/2,
  decrypt/2
]).

-define(VERSION_LINE, <<"age-encryption.org/v1">>).
-define(X25519_INFO, <<"age-encryption.org/v1/X25519">>).
-define(PQ_INFO, <<"age-encryption.org/mlkem768x25519">>).
-define(XWING_LABEL, <<92, 46, 47, 47, 94, 92>>).
-define(HPKE_SUITE_ID, <<"HPKE", 16#647A:16/big, 16#0001:16/big, 16#0003:16/big>>).
-define(CHUNK_SIZE, 65536).

-type xwing_sk() :: {binary(), <<_:256>>, <<_:256>>}.
-type decoded_recipient() :: {x25519, <<_:256>>} | {pq, <<_:9728>>}.
-type decoded_identity() :: {x25519, {<<_:256>>, <<_:256>>}} | {pq, xwing_sk()}.

%% ===================================================================
%% Key Management (Bech32 age1... / AGE-SECRET-KEY-1...)
%% ===================================================================

%% @doc Generates a fresh X25519 `{RecipientBech32, IdentityBech32}' keypair.
-spec generate_x25519() -> {binary(), binary()}.
generate_x25519() ->
  {Pub, Priv} = ecu_ecdh:keypair(x25519),
  {ok, Rec} = encode_recipient(Pub),
  {ok, Id} = encode_identity(Priv),
  {Rec, Id}.

%% @doc Derives `{RecipientBech32, IdentityBech32}' from a 32-byte X25519 secret key.
-spec keypair_from_secret(<<_:256>>) -> {ok, {binary(), binary()}} | {error, atom()}.
keypair_from_secret(Priv) when is_binary(Priv), byte_size(Priv) =:= 32 ->
  Pub = ecu_ecdh:x25519(Priv, <<9:8, 0:248>>),
  case Pub of
    <<0:256>> ->
      {error, invalid_key};
    _ ->
      {ok, Rec} = encode_recipient(Pub),
      {ok, Id} = encode_identity(Priv),
      {ok, {Rec, Id}}
  end;
keypair_from_secret(_) ->
  {error, invalid_key}.

%% @doc Encodes a 32-byte X25519 public key as an `age1...' Bech32 recipient string.
-spec encode_recipient(<<_:256>>) -> {ok, binary()} | {error, atom()}.
encode_recipient(<<Pub:32/binary>>) ->
  case Pub of
    <<0:256>> ->
      {error, invalid_key};
    _ ->
      case ecu_bech32:convert_bits(Pub, 8, 5, true) of
        {ok, Data5} -> ecu_bech32:encode(<<"age">>, Data5, bech32);
        {error, Reason} -> {error, Reason}
      end
  end;
encode_recipient(_) ->
  {error, invalid_key}.

%% @doc Decodes and validates an `age1...' Bech32 recipient string to a 32-byte public key.
-spec decode_recipient(binary() | string()) -> {ok, <<_:256>>} | {error, atom()}.
decode_recipient(Addr) when is_binary(Addr); is_list(Addr) ->
  case ecu_bech32:decode(Addr) of
    {ok, {<<"age">>, Data5, bech32}} ->
      case ecu_bech32:convert_bits(Data5, 5, 8, false) of
        {ok, <<0:256>>} -> {error, invalid_key};
        {ok, <<Pub:32/binary>>} -> {ok, Pub};
        {ok, _} -> {error, invalid_key_length};
        {error, Reason} -> {error, Reason}
      end;
    {ok, {_, _, bech32m}} ->
      {error, invalid_checksum_variant};
    {ok, _} ->
      {error, invalid_hrp};
    {error, Reason} ->
      {error, Reason}
  end;
decode_recipient(_) ->
  {error, invalid_argument}.

%% @doc Encodes a 32-byte X25519 private key as an `AGE-SECRET-KEY-1...' string.
-spec encode_identity(<<_:256>>) -> {ok, binary()} | {error, atom()}.
encode_identity(<<Priv:32/binary>>) ->
  case ecu_bech32:convert_bits(Priv, 8, 5, true) of
    {ok, Data5} ->
      case ecu_bech32:encode(<<"age-secret-key-">>, Data5, bech32) of
        {ok, Lower} -> {ok, list_to_binary(string:uppercase(binary_to_list(Lower)))};
        {error, Reason} -> {error, Reason}
      end;
    {error, Reason} ->
      {error, Reason}
  end;
encode_identity(_) ->
  {error, invalid_key}.

%% @doc Decodes an `AGE-SECRET-KEY-1...' Bech32 identity string to a 32-byte private key.
-spec decode_identity(binary() | string()) -> {ok, <<_:256>>} | {error, atom()}.
decode_identity(Id) when is_binary(Id); is_list(Id) ->
  case ecu_bech32:decode(Id) of
    {ok, {<<"age-secret-key-">>, Data5, bech32}} ->
      case ecu_bech32:convert_bits(Data5, 5, 8, false) of
        {ok, <<Priv:32/binary>>} -> {ok, Priv};
        {ok, _} -> {error, invalid_key_length};
        {error, Reason} -> {error, Reason}
      end;
    {ok, {_, _, bech32m}} ->
      {error, invalid_checksum_variant};
    {ok, _} ->
      {error, invalid_hrp};
    {error, Reason} ->
      {error, Reason}
  end;
decode_identity(_) ->
  {error, invalid_argument}.

%% ===================================================================
%% Post-Quantum Keys (age1pq1... / AGE-SECRET-KEY-PQ-1...)
%% ===================================================================

%% @doc Generates a fresh post-quantum X-Wing `{RecipientBech32, IdentityBech32}' keypair.
-spec generate_pq() -> {binary(), binary()}.
generate_pq() ->
  Seed = ecu_compat:strong_rand_bytes(32),
  {ok, Pair} = pq_keypair_from_secret(Seed),
  Pair.

%% @doc Derives `{RecipientBech32, IdentityBech32}' from a 32-byte X-Wing seed.
-spec pq_keypair_from_secret(<<_:256>>) -> {ok, {binary(), binary()}} | {error, atom()}.
pq_keypair_from_secret(<<Seed:32/binary>>) ->
  {PK, _SK} = xwing_keypair_from_seed(Seed),
  case encode_pq_recipient(PK) of
    {ok, Rec} ->
      {ok, Id} = encode_pq_identity(Seed),
      {ok, {Rec, Id}};
    {error, Reason} ->
      {error, Reason}
  end;
pq_keypair_from_secret(_) ->
  {error, invalid_key}.

%% @doc Encodes a 1216-byte X-Wing public key as an `age1pq1...' Bech32 string.
-spec encode_pq_recipient(<<_:9728>>) -> {ok, binary()} | {error, atom()}.
encode_pq_recipient(<<_EkM:1184/binary, PkX:32/binary>> = PK) ->
  case contributory_x25519(PkX, <<7:8, 0:248>>) of
    {ok, _} ->
      case ecu_bech32:convert_bits(PK, 8, 5, true) of
        {ok, Data5} -> ecu_bech32:encode(<<"age1pq">>, Data5, bech32);
        {error, Reason} -> {error, Reason}
      end;
    {error, _} ->
      {error, invalid_key}
  end;
encode_pq_recipient(_) ->
  {error, invalid_key}.

%% @doc Decodes and validates an `age1pq1...' Bech32 recipient string to a 1216-byte X-Wing public key.
-spec decode_pq_recipient(binary() | string()) -> {ok, <<_:9728>>} | {error, atom()}.
decode_pq_recipient(Addr) when is_binary(Addr); is_list(Addr) ->
  case ecu_bech32:decode_lenient(Addr) of
    {ok, {<<"age1pq">>, Data5, bech32}} ->
      case ecu_bech32:convert_bits(Data5, 5, 8, false) of
        {ok, <<EkM:1184/binary, PkX:32/binary>> = PK} ->
          try ecu_ml_kem:parameter_set(EkM) of
            ml_kem_768 ->
              case contributory_x25519(PkX, <<7:8, 0:248>>) of
                {ok, _} -> {ok, PK};
                {error, _} -> {error, invalid_key}
              end;
            _ ->
              {error, invalid_key}
          catch
            _:_ -> {error, invalid_key}
          end;
        {ok, _} ->
          {error, invalid_key_length};
        {error, Reason} ->
          {error, Reason}
      end;
    {ok, {_, _, bech32m}} ->
      {error, invalid_checksum_variant};
    {ok, _} ->
      {error, invalid_hrp};
    {error, Reason} ->
      {error, Reason}
  end;
decode_pq_recipient(_) ->
  {error, invalid_argument}.

%% @doc Encodes a 32-byte X-Wing seed as an `AGE-SECRET-KEY-PQ-1...' Bech32 string.
-spec encode_pq_identity(<<_:256>>) -> {ok, binary()} | {error, atom()}.
encode_pq_identity(<<Seed:32/binary>>) ->
  case ecu_bech32:convert_bits(Seed, 8, 5, true) of
    {ok, Data5} ->
      case ecu_bech32:encode(<<"age-secret-key-pq-">>, Data5, bech32) of
        {ok, Lower} -> {ok, list_to_binary(string:uppercase(binary_to_list(Lower)))};
        {error, Reason} -> {error, Reason}
      end;
    {error, Reason} ->
      {error, Reason}
  end;
encode_pq_identity(_) ->
  {error, invalid_key}.

%% @doc Decodes an `AGE-SECRET-KEY-PQ-1...' Bech32 identity string to a 32-byte X-Wing seed.
-spec decode_pq_identity(binary() | string()) -> {ok, <<_:256>>} | {error, atom()}.
decode_pq_identity(Id) when is_binary(Id); is_list(Id) ->
  case ecu_bech32:decode(Id) of
    {ok, {<<"age-secret-key-pq-">>, Data5, bech32}} ->
      case ecu_bech32:convert_bits(Data5, 5, 8, false) of
        {ok, <<Seed:32/binary>>} -> {ok, Seed};
        {ok, _} -> {error, invalid_key_length};
        {error, Reason} -> {error, Reason}
      end;
    {ok, {_, _, bech32m}} ->
      {error, invalid_checksum_variant};
    {ok, _} ->
      {error, invalid_hrp};
    {error, Reason} ->
      {error, Reason}
  end;
decode_pq_identity(_) ->
  {error, invalid_argument}.

%% ===================================================================
%% Encryption & Decryption (age-encryption.org/v1)
%% ===================================================================

%% @doc Encrypts Plaintext for one or more `age1...' X25519 recipients.
-spec encrypt([binary() | string()], binary()) -> {ok, binary()} | {error, atom()}.
encrypt([], _Plaintext) ->
  {error, empty_recipients};
encrypt(Recipients, Plaintext) when is_list(Recipients), is_binary(Plaintext) ->
  case decode_recipients(Recipients, []) of
    {ok, DecodedRecs} ->
      FileKey = ecu_compat:strong_rand_bytes(16),
      case build_stanzas(DecodedRecs, FileKey, []) of
        {ok, StanzasBin} ->
          HeaderNoMac = <<?VERSION_LINE/binary, "\n", StanzasBin/binary, "---">>,
          MacKey = ecu_compat:hkdf(sha256, FileKey, <<>>, <<"header">>, 32),
          Mac = ecu_compat:mac(hmac, sha256, MacKey, HeaderNoMac),
          MacB64 = b64_encode_unpadded(Mac),
          Header = <<HeaderNoMac/binary, " ", MacB64/binary, "\n">>,
          PayloadNonce = ecu_compat:strong_rand_bytes(16),
          PayloadKey = ecu_compat:hkdf(sha256, FileKey, PayloadNonce, <<"payload">>, 32),
          StreamCT = encrypt_stream(PayloadKey, Plaintext),
          {ok, <<Header/binary, PayloadNonce:16/binary, StreamCT/binary>>};
        {error, Reason} ->
          {error, Reason}
      end;
    {error, Reason} ->
      {error, Reason}
  end;
encrypt(_, _) ->
  {error, invalid_argument}.

%% @doc Decrypts an `age' v1 ciphertext using one or more `AGE-SECRET-KEY-1...' identities.
-spec decrypt([binary() | string()], binary()) -> {ok, binary()} | {error, atom()}.
decrypt([], _Ciphertext) ->
  {error, empty_identities};
decrypt(Identities, Ciphertext) when is_list(Identities), is_binary(Ciphertext) ->
  case decode_identities(Identities, []) of
    {ok, IdKeys} ->
      case parse_header(Ciphertext) of
        {ok, HeaderNoMac, Stanzas, MacTag, RestPayload} ->
          case unwrap_file_key(Stanzas, IdKeys) of
            {ok, FileKey} ->
              MacKey = ecu_compat:hkdf(sha256, FileKey, <<>>, <<"header">>, 32),
              ExpectedMac = ecu_compat:mac(hmac, sha256, MacKey, HeaderNoMac),
              case ecu_chacha20_poly1305:ct_eq(MacTag, ExpectedMac) of
                true ->
                  case RestPayload of
                    <<PayloadNonce:16/binary, StreamCT/binary>> ->
                      PayloadKey = ecu_compat:hkdf(
                        sha256, FileKey, PayloadNonce, <<"payload">>, 32
                      ),
                      decrypt_stream(PayloadKey, StreamCT);
                    _ ->
                      {error, truncated_payload}
                  end;
                false ->
                  {error, invalid_header_mac}
              end;
            {error, Reason} ->
              {error, Reason}
          end;
        {error, Reason} ->
          {error, Reason}
      end;
    {error, Reason} ->
      {error, Reason}
  end;
decrypt(_, _) ->
  {error, invalid_argument}.

%% ===================================================================
%% Internal Helpers: Stanzas & Header Parsing
%% ===================================================================

-spec decode_recipients([binary() | string()], [decoded_recipient()]) ->
  {ok, [decoded_recipient()]} | {error, atom()}.
decode_recipients([], Acc) ->
  Recs = lists:reverse(Acc),
  HasPQ = lists:any(fun({T, _}) -> T =:= pq end, Recs),
  HasClassic = lists:any(fun({T, _}) -> T =:= x25519 end, Recs),
  case HasPQ andalso HasClassic of
    true -> {error, mixed_pq_and_classic_recipients};
    false -> {ok, Recs}
  end;
decode_recipients([R | Rest], Acc) ->
  RBin = iolist_to_binary(R),
  RLower = list_to_binary(string:lowercase(binary_to_list(RBin))),
  case RLower of
    <<"age1pq1", _/binary>> ->
      case decode_pq_recipient(RBin) of
        {ok, PK} -> decode_recipients(Rest, [{pq, PK} | Acc]);
        {error, Reason} -> {error, Reason}
      end;
    _ ->
      case decode_recipient(RBin) of
        {ok, Pub} -> decode_recipients(Rest, [{x25519, Pub} | Acc]);
        {error, Reason} -> {error, Reason}
      end
  end.

-spec decode_identities([binary() | string()], [decoded_identity()]) ->
  {ok, [decoded_identity()]} | {error, atom()}.
decode_identities([], Acc) ->
  {ok, lists:reverse(Acc)};
decode_identities([Id | Rest], Acc) ->
  IdBin = iolist_to_binary(Id),
  IdLower = list_to_binary(string:lowercase(binary_to_list(IdBin))),
  case IdLower of
    <<"age-secret-key-pq-1", _/binary>> ->
      case decode_pq_identity(IdBin) of
        {ok, Seed} ->
          {_PK, SK} = xwing_keypair_from_seed(Seed),
          decode_identities(Rest, [{pq, SK} | Acc]);
        {error, Reason} ->
          {error, Reason}
      end;
    _ ->
      case decode_identity(IdBin) of
        {ok, Priv} ->
          Pub = ecu_ecdh:x25519(Priv, <<9:8, 0:248>>),
          decode_identities(Rest, [{x25519, {Priv, Pub}} | Acc]);
        {error, Reason} ->
          {error, Reason}
      end
  end.

-spec build_stanzas([decoded_recipient()], <<_:128>>, [binary()]) ->
  {ok, binary()} | {error, atom()}.
build_stanzas([], _FileKey, Acc) ->
  {ok, iolist_to_binary(lists:reverse(Acc))};
build_stanzas([{x25519, RecPub} | Rest], FileKey, Acc) ->
  {EphPub, EphPriv} = ecu_ecdh:keypair(x25519),
  case contributory_x25519(RecPub, EphPriv) of
    {ok, Shared} ->
      Salt = <<EphPub:32/binary, RecPub:32/binary>>,
      WrapKey = ecu_compat:hkdf(sha256, Shared, Salt, ?X25519_INFO, 32),
      {CT, Tag} = ecu_compat:aead_encrypt(chacha20_poly1305, WrapKey, <<0:96>>, FileKey, <<>>),
      Wrapped = <<CT:16/binary, Tag:16/binary>>,
      Stanza = <<
        "-> X25519 ",
        (b64_encode_unpadded(EphPub))/binary,
        "\n",
        (b64_encode_unpadded(Wrapped))/binary,
        "\n"
      >>,
      build_stanzas(Rest, FileKey, [Stanza | Acc]);
    {error, Reason} ->
      {error, Reason}
  end;
build_stanzas([{pq, RecPK} | Rest], FileKey, Acc) ->
  case hpke_seal_base(RecPK, ?PQ_INFO, FileKey) of
    {ok, Enc, Wrapped} ->
      Stanza = <<
        "-> mlkem768x25519 ",
        (b64_encode_unpadded(Enc))/binary,
        "\n",
        (b64_encode_unpadded(Wrapped))/binary,
        "\n"
      >>,
      build_stanzas(Rest, FileKey, [Stanza | Acc]);
    {error, Reason} ->
      {error, Reason}
  end.

-spec parse_header(binary()) ->
  {ok, binary(), [{binary(), [binary()], binary()}], <<_:256>>, binary()} | {error, atom()}.
parse_header(Bin) ->
  case split_line(Bin) of
    {ok, ?VERSION_LINE, AfterVersion} ->
      parse_stanzas(AfterVersion, [<<"\n">>, ?VERSION_LINE], []);
    _ ->
      {error, invalid_header}
  end.

-spec parse_stanzas(binary(), [binary()], [{binary(), [binary()], binary()}]) ->
  {ok, binary(), [{binary(), [binary()], binary()}], <<_:256>>, binary()} | {error, atom()}.
parse_stanzas(Bin, HeaderParts, Stanzas) ->
  case split_line(Bin) of
    {ok, <<"--- ", MacB64/binary>>, RestPayload} when Stanzas =/= [] ->
      case b64_decode_unpadded(MacB64) of
        {ok, <<MacTag:32/binary>>} ->
          HeaderNoMac = iolist_to_binary(lists:reverse([<<"---">> | HeaderParts])),
          {ok, HeaderNoMac, lists:reverse(Stanzas), MacTag, RestPayload};
        _ ->
          {error, invalid_header_mac}
      end;
    {ok, <<"-> ", ArgsLine/binary>>, AfterArgs} ->
      case binary:split(ArgsLine, <<" ">>, [global]) of
        [Type | Args] when Type =/= <<>> ->
          case parse_stanza_body(AfterArgs, [<<"\n">>, ArgsLine, <<"-> ">> | HeaderParts], []) of
            {ok, BodyBin, NewHeaderParts, AfterBody} ->
              parse_stanzas(AfterBody, NewHeaderParts, [{Type, Args, BodyBin} | Stanzas]);
            {error, Reason} ->
              {error, Reason}
          end;
        _ ->
          {error, invalid_stanza}
      end;
    _ ->
      {error, invalid_header}
  end.

-spec parse_stanza_body(binary(), [binary()], [binary()]) ->
  {ok, binary(), [binary()], binary()} | {error, atom()}.
parse_stanza_body(Bin, HeaderParts, BodyLines) ->
  case split_line(Bin) of
    {ok, Line, Rest} ->
      Len = byte_size(Line),
      NewHeaderParts = [<<"\n">>, Line | HeaderParts],
      if
        Len > 64 ->
          {error, invalid_stanza_body};
        Len =:= 64 ->
          parse_stanza_body(Rest, NewHeaderParts, [Line | BodyLines]);
        true ->
          FullB64 = iolist_to_binary(lists:reverse([Line | BodyLines])),
          case b64_decode_unpadded(FullB64) of
            {ok, BodyBin} -> {ok, BodyBin, NewHeaderParts, Rest};
            error -> {error, invalid_stanza_body}
          end
      end;
    error ->
      {error, invalid_header}
  end.

-spec unwrap_file_key([{binary(), [binary()], binary()}], [decoded_identity()]) ->
  {ok, <<_:128>>} | {error, atom()}.
unwrap_file_key([], _IdKeys) ->
  {error, no_matching_identity};
unwrap_file_key([{<<"X25519">>, [EphB64], <<CT:16/binary, Tag:16/binary>>} | Rest], IdKeys) ->
  case b64_decode_unpadded(EphB64) of
    {ok, <<EphPub:32/binary>>} ->
      case try_x25519_identities(IdKeys, EphPub, CT, Tag) of
        {ok, FileKey} -> {ok, FileKey};
        error -> unwrap_file_key(Rest, IdKeys)
      end;
    _ ->
      {error, invalid_stanza}
  end;
unwrap_file_key([{<<"X25519">>, _, _} | _], _IdKeys) ->
  {error, invalid_stanza};
unwrap_file_key(
  [{<<"mlkem768x25519">>, [EncB64], <<_:32/binary>> = Body} | Rest],
  IdKeys
) ->
  case b64_decode_unpadded(EncB64) of
    {ok, <<Enc:1120/binary>>} ->
      case try_pq_identities(IdKeys, Enc, Body) of
        {ok, FileKey} -> {ok, FileKey};
        {error, decap_error} -> {error, invalid_stanza};
        error -> unwrap_file_key(Rest, IdKeys)
      end;
    _ ->
      {error, invalid_stanza}
  end;
unwrap_file_key([{<<"mlkem768x25519">>, _, _} | _], _IdKeys) ->
  {error, invalid_stanza};
unwrap_file_key([_OtherStanza | Rest], IdKeys) ->
  unwrap_file_key(Rest, IdKeys).

-spec try_x25519_identities([decoded_identity()], <<_:256>>, <<_:128>>, <<_:128>>) ->
  {ok, <<_:128>>} | error.
try_x25519_identities([], _EphPub, _CT, _Tag) ->
  error;
try_x25519_identities([{x25519, {Priv, Pub}} | Rest], EphPub, CT, Tag) ->
  case contributory_x25519(EphPub, Priv) of
    {ok, Shared} ->
      Salt = <<EphPub:32/binary, Pub:32/binary>>,
      WrapKey = ecu_compat:hkdf(sha256, Shared, Salt, ?X25519_INFO, 32),
      case ecu_compat:aead_decrypt(chacha20_poly1305, WrapKey, <<0:96>>, CT, <<>>, Tag) of
        {ok, <<FileKey:16/binary>>} -> {ok, FileKey};
        _ -> try_x25519_identities(Rest, EphPub, CT, Tag)
      end;
    {error, _} ->
      try_x25519_identities(Rest, EphPub, CT, Tag)
  end;
try_x25519_identities([_Other | Rest], EphPub, CT, Tag) ->
  try_x25519_identities(Rest, EphPub, CT, Tag).

-spec try_pq_identities([decoded_identity()], <<_:8960>>, <<_:256>>) ->
  {ok, <<_:128>>} | {error, decap_error} | error.
try_pq_identities([], _Enc, _Body) ->
  error;
try_pq_identities([{pq, XWingSK} | Rest], Enc, Body) ->
  case hpke_open_base(Enc, XWingSK, ?PQ_INFO, Body) of
    {ok, <<FileKey:16/binary>>} -> {ok, FileKey};
    {error, decap_error} -> {error, decap_error};
    error -> try_pq_identities(Rest, Enc, Body)
  end;
try_pq_identities([_Other | Rest], Enc, Body) ->
  try_pq_identities(Rest, Enc, Body).

%% ===================================================================
%% Internal Helpers: X-Wing KEM & HPKE Base (RFC 9180)
%% ===================================================================

-spec xwing_keypair_from_seed(<<_:256>>) -> {<<_:9728>>, xwing_sk()}.
xwing_keypair_from_seed(Seed) ->
  <<D:32/binary, Z:32/binary, SkX:32/binary>> = ecu_compat:hash_xof(shake256, Seed, 768),
  {EkM, DkM} = ecu_ml_kem:keypair_from_seed_fips203(ml_kem_768, D, Z),
  PkX = ecu_ecdh:x25519(SkX, <<9:8, 0:248>>),
  {<<EkM:1184/binary, PkX:32/binary>>, {DkM, SkX, PkX}}.

-spec xwing_encaps(<<_:9728>>) -> {ok, <<_:8960>>, <<_:256>>} | {error, atom()}.
xwing_encaps(<<EkM:1184/binary, PkX:32/binary>>) ->
  try ecu_compat:mlkem_encaps(ml_kem_768, EkM) of
    {SsM, CtM} ->
      {CtX, EkX} = ecu_ecdh:keypair(x25519),
      case contributory_x25519(PkX, EkX) of
        {ok, SsX} ->
          SS = xwing_combiner(SsM, SsX, CtX, PkX),
          {ok, <<CtM:1088/binary, CtX:32/binary>>, SS};
        {error, Reason} ->
          {error, Reason}
      end
  catch
    _:_ -> {error, invalid_key}
  end.

-spec xwing_decaps(xwing_sk(), <<_:8960>>) -> {ok, <<_:256>>} | {error, decap_error}.
xwing_decaps({DkM, SkX, PkX}, <<CtM:1088/binary, CtX:32/binary>>) ->
  case contributory_x25519(CtX, SkX) of
    {ok, SsX} ->
      SsM = ecu_compat:mlkem_decaps(ml_kem_768, DkM, CtM),
      {ok, xwing_combiner(SsM, SsX, CtX, PkX)};
    {error, _} ->
      {error, decap_error}
  end.

-spec xwing_combiner(<<_:256>>, <<_:256>>, <<_:256>>, <<_:256>>) -> <<_:256>>.
xwing_combiner(SsM, SsX, CtX, PkX) ->
  ecu_compat:hash(
    sha3_256,
    <<SsM:32/binary, SsX:32/binary, CtX:32/binary, PkX:32/binary, ?XWING_LABEL/binary>>
  ).

-spec hpke_seal_base(<<_:9728>>, binary(), binary()) ->
  {ok, <<_:8960>>, binary()} | {error, atom()}.
hpke_seal_base(PK, Info, PT) ->
  case xwing_encaps(PK) of
    {ok, Enc, SS} ->
      {Key, Nonce} = hpke_key_schedule(SS, Info),
      {CT, Tag} = ecu_compat:aead_encrypt(chacha20_poly1305, Key, Nonce, PT, <<>>),
      {ok, Enc, <<CT/binary, Tag:16/binary>>};
    {error, Reason} ->
      {error, Reason}
  end.

-spec hpke_open_base(<<_:8960>>, xwing_sk(), binary(), <<_:256>>) ->
  {ok, binary()} | {error, decap_error} | error.
hpke_open_base(Enc, SK, Info, <<CT:16/binary, Tag:16/binary>>) ->
  case xwing_decaps(SK, Enc) of
    {ok, SS} ->
      {Key, Nonce} = hpke_key_schedule(SS, Info),
      ecu_compat:aead_decrypt(chacha20_poly1305, Key, Nonce, CT, <<>>, Tag);
    {error, decap_error} ->
      {error, decap_error}
  end.

-spec hpke_key_schedule(<<_:256>>, binary()) -> {<<_:256>>, <<_:96>>}.
hpke_key_schedule(SharedSecret, Info) ->
  PskIdHash = labeled_extract(<<>>, <<"psk_id_hash">>, <<>>),
  InfoHash = labeled_extract(<<>>, <<"info_hash">>, Info),
  Context = <<0:8, PskIdHash:32/binary, InfoHash:32/binary>>,
  Secret = labeled_extract(SharedSecret, <<"secret">>, <<>>),
  <<Key:32/binary>> = labeled_expand(Secret, <<"key">>, Context, 32),
  <<BaseNonce:12/binary>> = labeled_expand(Secret, <<"base_nonce">>, Context, 12),
  {Key, BaseNonce}.

-spec labeled_extract(binary(), binary(), binary()) -> binary().
labeled_extract(Salt, Label, IKM) ->
  ecu_hkdf:extract(sha256, Salt, <<"HPKE-v1", ?HPKE_SUITE_ID/binary, Label/binary, IKM/binary>>).

-spec labeled_expand(binary(), binary(), binary(), non_neg_integer()) -> binary().
labeled_expand(PRK, Label, Info, L) ->
  ecu_hkdf:expand(
    sha256,
    PRK,
    <<L:16/big-unsigned-integer, "HPKE-v1", ?HPKE_SUITE_ID/binary, Label/binary, Info/binary>>,
    L
  ).

%% ===================================================================
%% Internal Helpers: STREAM Payload
%% ===================================================================

-spec encrypt_stream(<<_:256>>, binary()) -> binary().
encrypt_stream(PayloadKey, Plaintext) ->
  encrypt_chunks(PayloadKey, 0, Plaintext, []).

-spec encrypt_chunks(<<_:256>>, non_neg_integer(), binary(), [binary()]) -> binary().
encrypt_chunks(PayloadKey, Counter, <<Chunk:?CHUNK_SIZE/binary, Rest/binary>>, Acc) when
  byte_size(Rest) > 0
->
  Nonce = <<Counter:88/big-unsigned-integer, 0:8>>,
  {CT, Tag} = ecu_compat:aead_encrypt(chacha20_poly1305, PayloadKey, Nonce, Chunk, <<>>),
  encrypt_chunks(PayloadKey, Counter + 1, Rest, [Tag, CT | Acc]);
encrypt_chunks(PayloadKey, Counter, FinalChunk, Acc) ->
  Nonce = <<Counter:88/big-unsigned-integer, 1:8>>,
  {CT, Tag} = ecu_compat:aead_encrypt(chacha20_poly1305, PayloadKey, Nonce, FinalChunk, <<>>),
  iolist_to_binary(lists:reverse([Tag, CT | Acc])).

-spec decrypt_stream(<<_:256>>, binary()) -> {ok, binary()} | {error, atom()}.
decrypt_stream(PayloadKey, StreamCT) ->
  decrypt_chunks(PayloadKey, 0, StreamCT, []).

-spec decrypt_chunks(<<_:256>>, non_neg_integer(), binary(), [binary()]) ->
  {ok, binary()} | {error, atom()}.
decrypt_chunks(_PayloadKey, _Counter, StreamCT, _Acc) when byte_size(StreamCT) < 16 ->
  {error, truncated_payload};
decrypt_chunks(PayloadKey, Counter, StreamCT, Acc) when
  byte_size(StreamCT) > ?CHUNK_SIZE + 16
->
  <<CT:?CHUNK_SIZE/binary, Tag:16/binary, Rest/binary>> = StreamCT,
  Nonce = <<Counter:88/big-unsigned-integer, 0:8>>,
  case ecu_compat:aead_decrypt(chacha20_poly1305, PayloadKey, Nonce, CT, <<>>, Tag) of
    {ok, PT} -> decrypt_chunks(PayloadKey, Counter + 1, Rest, [PT | Acc]);
    error -> {error, invalid_payload}
  end;
decrypt_chunks(PayloadKey, Counter, FinalStream, Acc) ->
  CTLen = byte_size(FinalStream) - 16,
  case Counter > 0 andalso CTLen =:= 0 of
    true ->
      {error, empty_final_chunk};
    false ->
      <<CT:CTLen/binary, Tag:16/binary>> = FinalStream,
      Nonce = <<Counter:88/big-unsigned-integer, 1:8>>,
      case ecu_compat:aead_decrypt(chacha20_poly1305, PayloadKey, Nonce, CT, <<>>, Tag) of
        {ok, PT} -> {ok, iolist_to_binary(lists:reverse([PT | Acc]))};
        error -> {error, invalid_payload}
      end
  end.

%% ===================================================================
%% Internal Helpers: Crypto & Base64
%% ===================================================================

-spec contributory_x25519(<<_:256>>, <<_:256>>) -> {ok, <<_:256>>} | {error, atom()}.
contributory_x25519(Pub, Priv) ->
  try ecu_ecdh:compute_key(x25519, Pub, Priv) of
    <<0:256>> -> {error, non_contributory_dh};
    <<Shared:32/binary>> -> {ok, Shared};
    _ -> {error, dh_failed}
  catch
    _:_ -> {error, non_contributory_dh}
  end.

-spec split_line(binary()) -> {ok, binary(), binary()} | error.
split_line(Bin) ->
  case binary:split(Bin, <<"\n">>) of
    [Line, Rest] -> {ok, Line, Rest};
    _ -> error
  end.

-spec b64_encode_unpadded(binary()) -> binary().
b64_encode_unpadded(Bin) ->
  base64:encode(Bin, #{padding => false}).

-spec b64_decode_unpadded(binary()) -> {ok, binary()} | error.
b64_decode_unpadded(B64) when is_binary(B64) ->
  case binary:match(B64, <<"=">>) of
    nomatch ->
      try base64:decode(B64, #{padding => false}) of
        Decoded ->
          %% Re-encode to ensure canonical unpadded base64 (no non-zero trailing bits)
          case b64_encode_unpadded(Decoded) =:= B64 of
            true -> {ok, Decoded};
            false -> error
          end
      catch
        _:_ -> error
      end;
    _ ->
      error
  end.

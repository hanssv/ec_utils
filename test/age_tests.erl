%%%-------------------------------------------------------------------
%%% @doc
%%% EUnit tests for RFC 8439 ChaCha20-Poly1305 (`ecu_chacha20_poly1305`)
%%% and `age' v1 encryption (`ecu_age`).
%%% @end
%%%-------------------------------------------------------------------
-module(age_tests).

-include_lib("eunit/include/eunit.hrl").

%% ===================================================================
%% RFC 8439 §2.8.2 ChaCha20-Poly1305 Test Vector
%% ===================================================================

rfc8439_aead_vector_test() ->
  Key = binary:decode_hex(<<"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f">>),
  Nonce = binary:decode_hex(<<"070000004041424344454647">>),
  AAD = binary:decode_hex(<<"50515253c0c1c2c3c4c5c6c7">>),
  PT =
    <<"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.">>,
  ExpectedCT = binary:decode_hex(
    <<
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
      "3ff4def08e4b7a9de576d26586cec64b6116"
    >>
  ),
  ExpectedTag = binary:decode_hex(<<"1ae10b594f09e26a7e902ecbd0600691">>),

  {CT, Tag} = ecu_chacha20_poly1305:encrypt(Key, Nonce, PT, AAD),
  ?assertEqual(ExpectedCT, CT),
  ?assertEqual(ExpectedTag, Tag),
  ?assertEqual({ok, PT}, ecu_chacha20_poly1305:decrypt(Key, Nonce, CT, AAD, Tag)),

  %% Tampered tag / AAD / CT must fail
  <<T0:8, TRest/binary>> = Tag,
  ?assertEqual(
    error, ecu_chacha20_poly1305:decrypt(Key, Nonce, CT, AAD, <<(T0 bxor 1):8, TRest/binary>>)
  ),
  ?assertEqual(error, ecu_chacha20_poly1305:decrypt(Key, Nonce, CT, <<"bad">>, Tag)),

  %% Also verify ecu_compat matches OTP crypto
  {OtpCT, OtpTag} = ecu_compat:aead_encrypt(chacha20_poly1305, Key, Nonce, PT, AAD),
  ?assertEqual(ExpectedCT, OtpCT),
  ?assertEqual(ExpectedTag, OtpTag),
  ?assertEqual({ok, PT}, ecu_compat:aead_decrypt(chacha20_poly1305, Key, Nonce, OtpCT, AAD, OtpTag)).

%% ===================================================================
%% age v1 Encrypt / Decrypt & Bidirectional Rust `age` Interop
%% ===================================================================

age_roundtrip_and_interop_test() ->
  {Rec1, Id1} = ecu_age:generate_x25519(),
  {Rec2, Id2} = ecu_age:generate_x25519(),
  ?assertMatch(<<"age1", _/binary>>, Rec1),
  ?assertMatch(<<"AGE-SECRET-KEY-1", _/binary>>, Id1),

  Payloads = [
    <<>>,
    <<"Hello, age-encryption.org/v1!">>,
    binary:copy(<<16#AB>>, 65536),
    binary:copy(<<16#CD>>, 150000)
  ],

  lists:foreach(
    fun(PT) ->
      {ok, CT} = ecu_age:encrypt([Rec1, Rec2], PT),
      ?assertEqual({ok, PT}, ecu_age:decrypt([Id1], CT)),
      ?assertEqual({ok, PT}, ecu_age:decrypt([Id2], CT)),

      case ecu_age_nif:is_available() of
        true ->
          %% Erlang encrypt -> Rust `age` decrypt
          ?assertEqual(PT, ecu_age_nif:decrypt([Id1], CT)),
          ?assertEqual(PT, ecu_age_nif:decrypt([Id2], CT)),
          %% Rust `age` encrypt -> Erlang decrypt
          RustCT = ecu_age_nif:encrypt([Rec1, Rec2], PT),
          ?assertEqual({ok, PT}, ecu_age:decrypt([Id1], RustCT)),
          ?assertEqual({ok, PT}, ecu_age:decrypt([Id2], RustCT));
        false ->
          ok
      end
    end,
    Payloads
  ).

%% ===================================================================
%% Negative & Adversarial Boundary Tests
%% ===================================================================

age_negative_tests_test() ->
  {Rec1, Id1} = ecu_age:generate_x25519(),
  {_Rec2, Id2} = ecu_age:generate_x25519(),
  PT = <<"secret payload">>,
  {ok, CT} = ecu_age:encrypt([Rec1], PT),

  %% Wrong identity
  ?assertEqual({error, no_matching_identity}, ecu_age:decrypt([Id2], CT)),

  %% Empty recipients / identities
  ?assertEqual({error, empty_recipients}, ecu_age:encrypt([], PT)),
  ?assertEqual({error, empty_identities}, ecu_age:decrypt([], CT)),

  %% Tampered last byte (payload tag)
  Prefix = binary:part(CT, 0, byte_size(CT) - 1),
  Last = binary:last(CT) bxor 1,
  ?assertEqual({error, invalid_payload}, ecu_age:decrypt([Id1], <<Prefix/binary, Last:8>>)),

  %% Truncated payload
  ?assertMatch({error, _}, ecu_age:decrypt([Id1], binary:part(CT, 0, byte_size(CT) - 10))),

  %% Trailing bytes after final chunk
  ?assertEqual({error, invalid_payload}, ecu_age:decrypt([Id1], <<CT/binary, 0:8>>)),

  %% Invalid Bech32 keys & zero pubkey
  ?assertEqual({error, invalid_key}, ecu_age:encode_recipient(<<0:256>>)),
  ?assertMatch({error, _}, ecu_age:decode_recipient(<<"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4">>)),
  {ok, Conv0} = ecu_bech32:convert_bits(<<0:256>>, 8, 5, true),
  {ok, ZeroAddr} = ecu_bech32:encode(<<"age">>, Conv0, bech32),
  ?assertEqual({error, invalid_key}, ecu_age:decode_recipient(ZeroAddr)),
  {ok, Conv1} = ecu_bech32:convert_bits(<<1:256>>, 8, 5, true),
  {ok, Bech32mAddr} = ecu_bech32:encode(<<"age">>, Conv1, bech32m),
  ?assertEqual({error, invalid_checksum_variant}, ecu_age:decode_recipient(Bech32mAddr)),

  %% Invalid Bech32 identities (wrong HRP, bech32m variant, wrong length)
  ?assertEqual({error, invalid_hrp}, ecu_age:decode_identity(Rec1)),
  {ok, Bech32mId} = ecu_bech32:encode(<<"age-secret-key-">>, Conv1, bech32m),
  ?assertEqual({error, invalid_checksum_variant}, ecu_age:decode_identity(Bech32mId)),
  {ok, ShortConv} = ecu_bech32:convert_bits(<<1:248>>, 8, 5, true),
  {ok, ShortId} = ecu_bech32:encode(<<"age-secret-key-">>, ShortConv, bech32),
  ?assertEqual({error, invalid_key_length}, ecu_age:decode_identity(ShortId)),

  %% Multi-chunk STREAM ending with an empty final chunk must be rejected
  {ok, RecPriv} = ecu_age:decode_identity(Id1),
  RecPub = ecu_ecdh:x25519(RecPriv, <<9:8, 0:248>>),
  {EphPub, EphPriv} = ecu_ecdh:keypair(x25519),
  Shared = ecu_ecdh:compute_key(x25519, RecPub, EphPriv),
  FileKey = <<16#01:128>>,
  WrapKey = ecu_compat:hkdf(
    sha256, Shared, <<EphPub:32/binary, RecPub:32/binary>>, <<"age-encryption.org/v1/X25519">>, 32
  ),
  {WCT, WTag} = ecu_compat:aead_encrypt(chacha20_poly1305, WrapKey, <<0:96>>, FileKey, <<>>),
  Stanza = <<
    "-> X25519 ",
    (base64:encode(EphPub, #{padding => false}))/binary,
    "\n",
    (base64:encode(<<WCT:16/binary, WTag:16/binary>>, #{padding => false}))/binary,
    "\n"
  >>,
  HeaderNoMac = <<"age-encryption.org/v1\n", Stanza/binary, "---">>,
  MacKey = ecu_compat:hkdf(sha256, FileKey, <<>>, <<"header">>, 32),
  Mac = ecu_compat:mac(hmac, sha256, MacKey, HeaderNoMac),
  Header = <<HeaderNoMac/binary, " ", (base64:encode(Mac, #{padding => false}))/binary, "\n">>,
  PayloadNonce = <<0:128>>,
  PayloadKey = ecu_compat:hkdf(sha256, FileKey, PayloadNonce, <<"payload">>, 32),
  {C0, T0} = ecu_compat:aead_encrypt(
    chacha20_poly1305, PayloadKey, <<0:88, 0:8>>, binary:copy(<<0>>, 65536), <<>>
  ),
  {C1, T1} = ecu_compat:aead_encrypt(chacha20_poly1305, PayloadKey, <<1:88, 1:8>>, <<>>, <<>>),
  BadEmptyFinal =
    <<Header/binary, PayloadNonce:16/binary, C0/binary, T0:16/binary, C1/binary, T1:16/binary>>,
  ?assertEqual({error, empty_final_chunk}, ecu_age:decrypt([Id1], BadEmptyFinal)).

%% ===================================================================
%% Post-Quantum age (mlkem768x25519 / X-Wing) Tests
%% ===================================================================

age_pq_roundtrip_and_interop_test() ->
  {Rec1, Id1} = ecu_age:generate_pq(),
  {Rec2, Id2} = ecu_age:generate_pq(),
  ?assertMatch(<<"age1pq1", _/binary>>, Rec1),
  ?assertMatch(<<"AGE-SECRET-KEY-PQ-1", _/binary>>, Id1),

  {ok, Seed1} = ecu_age:decode_pq_identity(Id1),
  ?assertEqual({ok, {Rec1, Id1}}, ecu_age:pq_keypair_from_secret(Seed1)),

  Payloads = [
    <<>>,
    <<"Post-quantum age with X-Wing + HPKE!">>,
    binary:copy(<<16#5A>>, 65536),
    binary:copy(<<16#A5>>, 150000)
  ],

  lists:foreach(
    fun(PT) ->
      {ok, CT} = ecu_age:encrypt([Rec1, Rec2], PT),
      ?assertEqual({ok, PT}, ecu_age:decrypt([Id1], CT)),
      ?assertEqual({ok, PT}, ecu_age:decrypt([Id2], CT)),

      case ecu_age_nif:is_available() of
        true ->
          %% Erlang PQ encrypt -> Rust `age::pq` decrypt
          ?assertEqual(PT, ecu_age_nif:decrypt([Id1], CT)),
          ?assertEqual(PT, ecu_age_nif:decrypt([Id2], CT)),
          %% Rust `age::pq` encrypt -> Erlang PQ decrypt
          RustCT = ecu_age_nif:encrypt([Rec1, Rec2], PT),
          ?assertEqual({ok, PT}, ecu_age:decrypt([Id1], RustCT)),
          ?assertEqual({ok, PT}, ecu_age:decrypt([Id2], RustCT));
        false ->
          ok
      end
    end,
    Payloads
  ),

  case ecu_age_nif:is_available() of
    true ->
      %% Rust-generated PQ keypair accepted by Erlang
      {RustRec, RustId} = ecu_age_nif:generate_pq(),
      {ok, RustCT2} = ecu_age:encrypt([RustRec], <<"cross-key">>),
      ?assertEqual({ok, <<"cross-key">>}, ecu_age:decrypt([RustId], RustCT2));
    false ->
      ok
  end.

age_pq_negative_tests_test() ->
  {PQRec1, PQId1} = ecu_age:generate_pq(),
  {_PQRec2, PQId2} = ecu_age:generate_pq(),
  {ClassicRec, ClassicId} = ecu_age:generate_x25519(),

  %% Mixing PQ and classic recipients must be rejected
  ?assertEqual(
    {error, mixed_pq_and_classic_recipients},
    ecu_age:encrypt([PQRec1, ClassicRec], <<"mix">>)
  ),

  %% Wrong PQ identity or classic identity cannot decrypt PQ file
  {ok, PQCT} = ecu_age:encrypt([PQRec1], <<"pq secret">>),
  ?assertEqual({error, no_matching_identity}, ecu_age:decrypt([PQId2], PQCT)),
  ?assertEqual({error, no_matching_identity}, ecu_age:decrypt([ClassicId], PQCT)),

  %% Invalid PQ recipient: low-order X25519 suffix, wrong length, bech32m, wrong HRP
  {ok, ValidPQPK} = ecu_age:decode_pq_recipient(PQRec1),
  <<EkM:1184/binary, _PkX:32/binary>> = ValidPQPK,
  LowOrderPK = <<EkM:1184/binary, 1:8, 0:248>>,
  ?assertEqual({error, invalid_key}, ecu_age:encode_pq_recipient(LowOrderPK)),
  {ok, LowConv} = ecu_bech32:convert_bits(LowOrderPK, 8, 5, true),
  {ok, LowAddr} = ecu_bech32:encode(<<"age1pq">>, LowConv, bech32),
  ?assertEqual({error, invalid_key}, ecu_age:decode_pq_recipient(LowAddr)),
  {ok, ShortPQConv} = ecu_bech32:convert_bits(<<EkM:1184/binary, 1:248>>, 8, 5, true),
  {ok, ShortPQAddr} = ecu_bech32:encode(<<"age1pq">>, ShortPQConv, bech32),
  ?assertEqual({error, invalid_key_length}, ecu_age:decode_pq_recipient(ShortPQAddr)),
  {ok, ValidConv} = ecu_bech32:convert_bits(ValidPQPK, 8, 5, true),
  {ok, Bech32mPQ} = ecu_bech32:encode(<<"age1pq">>, ValidConv, bech32m),
  ?assertEqual({error, invalid_checksum_variant}, ecu_age:decode_pq_recipient(Bech32mPQ)),
  ?assertEqual({error, invalid_hrp}, ecu_age:decode_pq_recipient(ClassicRec)),

  %% Invalid PQ identity
  ?assertEqual({error, invalid_hrp}, ecu_age:decode_pq_identity(ClassicId)),
  {ok, IdConv} = ecu_bech32:convert_bits(<<1:256>>, 8, 5, true),
  {ok, Bech32mPQId} = ecu_bech32:encode(<<"age-secret-key-pq-">>, IdConv, bech32m),
  ?assertEqual({error, invalid_checksum_variant}, ecu_age:decode_pq_identity(Bech32mPQId)),

  %% Non-contributory X25519 share in mlkem768x25519 stanza must fail as invalid_stanza
  [HeaderLine, StanzaLine, BodyLine | _] = binary:split(PQCT, <<"\n">>, [global]),
  <<"-> mlkem768x25519 ", EncB64/binary>> = StanzaLine,
  <<CtM:1088/binary, _CtX:32/binary>> = base64:decode(EncB64, #{padding => false}),
  BadEncB64 = base64:encode(<<CtM:1088/binary, 1:8, 0:248>>, #{padding => false}),
  BadStanzaHeader = <<
    HeaderLine/binary,
    "\n",
    "-> mlkem768x25519 ",
    BadEncB64/binary,
    "\n",
    BodyLine/binary,
    "\n",
    "--- ",
    (binary:copy(<<"A">>, 43))/binary,
    "\n",
    0:256
  >>,
  ?assertEqual({error, invalid_stanza}, ecu_age:decrypt([PQId1], BadStanzaHeader)).

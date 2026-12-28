%%%-------------------------------------------------------------------
%%% @doc
%%% EUnit tests for `ecu_aes_gcm' (FIPS 197 + NIST SP 800-38D)
%%% and `ecu_compat' AES-GCM dispatch.
%%% @end
%%%-------------------------------------------------------------------
-module(aes_gcm_tests).

-include_lib("eunit/include/eunit.hrl").

%% NIST SP 800-38D Appendix B Test Case 1 (AES-128, empty PT & AAD)
nist_tc1_aes128_empty_test() ->
  Key = <<0:128>>,
  IV = <<0:96>>,
  {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, <<>>, <<>>),
  ?assertEqual(<<>>, CT),
  ?assertEqual(binary:decode_hex(<<"58E2FCCEFA7E3061367F1D57A4E7455A">>), Tag),
  ?assertEqual({ok, <<>>}, ecu_aes_gcm:decrypt(Key, IV, CT, <<>>, Tag)).

%% NIST SP 800-38D Appendix B Test Case 2 (AES-128, 16-byte PT)
nist_tc2_aes128_block_test() ->
  Key = <<0:128>>,
  IV = <<0:96>>,
  PT = <<0:128>>,
  {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, PT, <<>>),
  ?assertEqual(binary:decode_hex(<<"0388DACE60B6A392F328C2B971B2FE78">>), CT),
  ?assertEqual(binary:decode_hex(<<"AB6E47D42CEC13BDF53A67B21257BDDF">>), Tag),
  ?assertEqual({ok, PT}, ecu_aes_gcm:decrypt(Key, IV, CT, <<>>, Tag)).

%% NIST SP 800-38D Appendix B Test Case 4 (AES-128, 60-byte PT + 20-byte AAD)
nist_tc4_aes128_aad_test() ->
  Key = binary:decode_hex(<<"FEFFE9928665731C6D6A8F9467308308">>),
  IV = binary:decode_hex(<<"CAFEBABEFACEDBADDECAF888">>),
  PT = binary:decode_hex(
    <<
      "D9313225F88406E5A55909C5AFF5269A"
      "86A7A9531534F7DA2E4C303D8A318A72"
      "1C3C0C95956809532FCF0E2449A6B525"
      "B16AEDF5AA0DE657BA637B39"
    >>
  ),
  AAD = binary:decode_hex(<<"FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2">>),
  ExpectedCT = binary:decode_hex(
    <<
      "42831EC2217774244B7221B784D0D49C"
      "E3AA212F2C02A4E035C17E2329ACA12E"
      "21D514B25466931C7D8F6A5AAC84AA05"
      "1BA30B396A0AAC973D58E091"
    >>
  ),
  ExpectedTag = binary:decode_hex(<<"5BC94FBC3221A5DB94FAE95AE7121A47">>),
  {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, PT, AAD),
  ?assertEqual(ExpectedCT, CT),
  ?assertEqual(ExpectedTag, Tag),
  ?assertEqual({ok, PT}, ecu_aes_gcm:decrypt(Key, IV, CT, AAD, Tag)).

%% NIST SP 800-38D Appendix B Test Case 6 (AES-128, 60-byte IV + 20-byte AAD)
nist_tc6_aes128_long_iv_test() ->
  Key = binary:decode_hex(<<"FEFFE9928665731C6D6A8F9467308308">>),
  IV = binary:decode_hex(
    <<
      "9313225DF88406E555909C5AFF5269AA"
      "6A7A9538534F7DA1E4C303D2A318A728"
      "C3C0C95156809539FCF0E2429A6B5254"
      "16AEDBF5A0DE6A57A637B39B"
    >>
  ),
  PT = binary:decode_hex(
    <<
      "D9313225F88406E5A55909C5AFF5269A"
      "86A7A9531534F7DA2E4C303D8A318A72"
      "1C3C0C95956809532FCF0E2449A6B525"
      "B16AEDF5AA0DE657BA637B39"
    >>
  ),
  AAD = binary:decode_hex(<<"FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2">>),
  ExpectedCT = binary:decode_hex(
    <<
      "8CE24998625615B603A033ACA13FB894"
      "BE9112A5C3A211A8BA262A3CCA7E2CA7"
      "01E4A9A4FBA43C90CCDCB281D48C7C6F"
      "D62875D2ACA417034C34AEE5"
    >>
  ),
  ExpectedTag = binary:decode_hex(<<"619CC5AEFFFE0BFA462AF43C1699D050">>),
  {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, PT, AAD),
  ?assertEqual(ExpectedCT, CT),
  ?assertEqual(ExpectedTag, Tag),
  ?assertEqual({ok, PT}, ecu_aes_gcm:decrypt(Key, IV, CT, AAD, Tag)).

%% NIST SP 800-38D Appendix B Test Case 16 (AES-256, 60-byte PT + 20-byte AAD)
nist_tc16_aes256_aad_test() ->
  Key = binary:decode_hex(<<"FEFFE9928665731C6D6A8F9467308308FEFFE9928665731C6D6A8F9467308308">>),
  IV = binary:decode_hex(<<"CAFEBABEFACEDBADDECAF888">>),
  PT = binary:decode_hex(
    <<
      "D9313225F88406E5A55909C5AFF5269A"
      "86A7A9531534F7DA2E4C303D8A318A72"
      "1C3C0C95956809532FCF0E2449A6B525"
      "B16AEDF5AA0DE657BA637B39"
    >>
  ),
  AAD = binary:decode_hex(<<"FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2">>),
  ExpectedCT = binary:decode_hex(
    <<
      "522DC1F099567D07F47F37A32A84427D"
      "643A8CDCBFE5C0C97598A2BD2555D1AA"
      "8CB08E48590DBB3DA7B08B1056828838"
      "C5F61E6393BA7A0ABCC9F662"
    >>
  ),
  ExpectedTag = binary:decode_hex(<<"76FC6ECE0F4E1768CDDF8853BB2D551B">>),
  {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, PT, AAD),
  ?assertEqual(ExpectedCT, CT),
  ?assertEqual(ExpectedTag, Tag),
  ?assertEqual({ok, PT}, ecu_aes_gcm:decrypt(Key, IV, CT, AAD, Tag)).

otp_differential_and_compat_test() ->
  OrigMode = ecu_compat:mode(),
  try
    lists:foreach(
      fun({Alg, KeyLen}) ->
        Key = crypto:strong_rand_bytes(KeyLen),
        lists:foreach(
          fun(IVLen) ->
            IV = crypto:strong_rand_bytes(IVLen),
            lists:foreach(
              fun(PTLen) ->
                PT = crypto:strong_rand_bytes(PTLen),
                AAD = <<"aad-", (integer_to_binary(PTLen))/binary>>,
                {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, PT, AAD),
                {OtpCT, OtpTag} = crypto:crypto_one_time_aead(Alg, Key, IV, PT, AAD, true),
                ?assertEqual(OtpCT, CT),
                ?assertEqual(OtpTag, Tag),
                ?assertEqual({ok, PT}, ecu_aes_gcm:decrypt(Key, IV, CT, AAD, Tag)),
                ok = ecu_compat:set_mode(pure),
                ?assertEqual({CT, Tag}, ecu_compat:aead_encrypt(Alg, Key, IV, PT, AAD)),
                ?assertEqual({ok, PT}, ecu_compat:aead_decrypt(Alg, Key, IV, CT, AAD, Tag)),
                ok = ecu_compat:set_mode(otp),
                ?assertEqual({CT, Tag}, ecu_compat:aead_encrypt(Alg, Key, IV, PT, AAD)),
                ?assertEqual({ok, PT}, ecu_compat:aead_decrypt(Alg, Key, IV, CT, AAD, Tag))
              end,
              [0, 1, 15, 16, 17, 1024]
            )
          end,
          [1, 12, 16]
        )
      end,
      [{aes_128_gcm, 16}, {aes_256_gcm, 32}]
    )
  after
    ok = ecu_compat:set_mode(OrigMode)
  end.

negative_and_tamper_test() ->
  Key = <<1:128>>,
  IV = <<2:96>>,
  PT = <<"Authenticated plaintext payload">>,
  AAD = <<"header-aad">>,
  {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, PT, AAD),
  %% Bit-flipped tag, ciphertext, and AAD
  <<T0:8, TRest/binary>> = Tag,
  ?assertEqual(error, ecu_aes_gcm:decrypt(Key, IV, CT, AAD, <<(T0 bxor 1):8, TRest/binary>>)),
  <<C0:8, CRest/binary>> = CT,
  ?assertEqual(error, ecu_aes_gcm:decrypt(Key, IV, <<(C0 bxor 1):8, CRest/binary>>, AAD, Tag)),
  ?assertEqual(error, ecu_aes_gcm:decrypt(Key, IV, CT, <<"tampered-aad">>, Tag)),
  %% Invalid key sizes (15, 24, 33 bytes), empty IV, bad tag size
  ?assertError(badarg, ecu_aes_gcm:encrypt(<<0:120>>, IV, PT, AAD)),
  ?assertError(badarg, ecu_aes_gcm:encrypt(<<0:192>>, IV, PT, AAD)),
  ?assertError(badarg, ecu_aes_gcm:encrypt(<<0:264>>, IV, PT, AAD)),
  ?assertError(badarg, ecu_aes_gcm:encrypt(Key, <<>>, PT, AAD)),
  ?assertEqual(error, ecu_aes_gcm:decrypt(<<0:120>>, IV, CT, AAD, Tag)),
  ?assertEqual(error, ecu_aes_gcm:decrypt(Key, <<>>, CT, AAD, Tag)),
  ?assertEqual(error, ecu_aes_gcm:decrypt(Key, IV, CT, AAD, <<1:120>>)).

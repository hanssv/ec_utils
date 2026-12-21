%%%-------------------------------------------------------------------
%%% @doc
%%% QuickCheck properties for `ecu_aes_gcm' (AES-128-GCM and AES-256-GCM)
%%% and `ecu_compat' AEAD dispatch against OTP `crypto'.
%%% @end
%%%-------------------------------------------------------------------
-module(aes_gcm_eqc).

-include_lib("eqc/include/eqc.hrl").

-compile([export_all, nowarn_export_all]).

%% ===================================================================
%% Generators
%% ===================================================================

gen_iv() ->
  oneof([
    binary(12),
    ?LET(N, choose(1, 32), binary(N))
  ]).

gen_payload() ->
  oneof([
    <<>>,
    binary(),
    ?LET(N, choose(15, 65), binary(N)),
    ?LET(N, choose(1024, 4096), binary(N))
  ]).

flip_first_byte(<<B:8, Rest/binary>>) ->
  <<(B bxor 16#01):8, Rest/binary>>;
flip_first_byte(<<>>) ->
  <<1>>.

%% ===================================================================
%% Properties
%% ===================================================================

prop_aes_128_gcm_matches_otp() ->
  ?FORALL(
    {Key, IV, AAD, PT},
    {binary(16), gen_iv(), binary(), gen_payload()},
    check_matches_otp(aes_128_gcm, Key, IV, AAD, PT)
  ).

prop_aes_256_gcm_matches_otp() ->
  ?FORALL(
    {Key, IV, AAD, PT},
    {binary(32), gen_iv(), binary(), gen_payload()},
    check_matches_otp(aes_256_gcm, Key, IV, AAD, PT)
  ).

prop_aes_gcm_compat_pure_vs_otp() ->
  ?FORALL(
    {{Alg, Key}, IV, AAD, PT},
    {oneof([{aes_128_gcm, binary(16)}, {aes_256_gcm, binary(32)}]), binary(12), binary(), binary()},
    begin
      OrigMode = ecu_compat:mode(),
      try
        ok = ecu_compat:set_mode(pure),
        {PureCT, PureTag} = ecu_compat:aead_encrypt(Alg, Key, IV, PT, AAD),
        PureDec = ecu_compat:aead_decrypt(Alg, Key, IV, PureCT, AAD, PureTag),
        ok = ecu_compat:set_mode(otp),
        {OtpCT, OtpTag} = ecu_compat:aead_encrypt(Alg, Key, IV, PT, AAD),
        OtpDec = ecu_compat:aead_decrypt(Alg, Key, IV, OtpCT, AAD, OtpTag),
        PureCT =:= OtpCT andalso PureTag =:= OtpTag andalso
          PureDec =:= {ok, PT} andalso OtpDec =:= {ok, PT}
      after
        ok = ecu_compat:set_mode(OrigMode)
      end
    end
  ).

check_matches_otp(Alg, Key, IV, AAD, PT) ->
  {CT, Tag} = ecu_aes_gcm:encrypt(Key, IV, PT, AAD),
  {OtpCT, OtpTag} = crypto:crypto_one_time_aead(Alg, Key, IV, PT, AAD, true),
  DecOk = ecu_aes_gcm:decrypt(Key, IV, CT, AAD, Tag) =:= {ok, PT},
  BadTagReject = ecu_aes_gcm:decrypt(Key, IV, CT, AAD, flip_first_byte(Tag)) =:= error,
  BadAADReject = ecu_aes_gcm:decrypt(Key, IV, CT, flip_first_byte(AAD), Tag) =:= error,
  CT =:= OtpCT andalso Tag =:= OtpTag andalso DecOk andalso BadTagReject andalso BadAADReject.

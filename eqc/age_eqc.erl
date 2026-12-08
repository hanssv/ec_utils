%%%-------------------------------------------------------------------
%%% @doc
%%% QuickCheck properties for `ecu_chacha20_poly1305' and `ecu_age'.
%%%
%%% Includes differential checks against OTP `crypto' and `ecu_age_nif'
%%% (`age' 0.13.0 Rust crate), as well as adversarial/negative properties
%%% for tampered payloads, wrong identities, and invalid Bech32 keys.
%%% @end
%%%-------------------------------------------------------------------
-module(age_eqc).

-include_lib("eqc/include/eqc.hrl").

-compile([export_all, nowarn_export_all]).

%% ===================================================================
%% Generators
%% ===================================================================

gen_keypair() ->
  ?LET(
    Seed,
    binary(32),
    begin
      {ok, Pair} = ecu_age:keypair_from_secret(Seed),
      Pair
    end
  ).

gen_payload() ->
  oneof([
    <<>>,
    binary(),
    ?LET(N, choose(65500, 65600), binary(N)),
    ?LET(N, choose(131070, 140000), binary(N))
  ]).

gen_invalid_recipient() ->
  {ok, Conv0} = ecu_bech32:convert_bits(<<0:256>>, 8, 5, true),
  {ok, ZeroAddr} = ecu_bech32:encode(<<"age">>, Conv0, bech32),
  {ok, Conv1} = ecu_bech32:convert_bits(<<1:256>>, 8, 5, true),
  {ok, Bech32mAddr} = ecu_bech32:encode(<<"age">>, Conv1, bech32m),
  {ok, WrongHrp} = ecu_bech32:encode(<<"bc">>, Conv1, bech32),
  oneof([ZeroAddr, Bech32mAddr, WrongHrp, <<"not-bech32">>, <<"age1invalid">>]).

flip_byte_at(Bin, Idx) ->
  Pos = Idx rem byte_size(Bin),
  <<Pre:Pos/binary, B:8, Post/binary>> = Bin,
  <<Pre/binary, (B bxor 16#01):8, Post/binary>>.

%% ===================================================================
%% Properties
%% ===================================================================

prop_chacha20_poly1305_matches_otp() ->
  ?FORALL(
    {Key, Nonce, AAD, PT},
    {binary(32), binary(12), binary(), binary()},
    begin
      {CT, Tag} = ecu_chacha20_poly1305:encrypt(Key, Nonce, PT, AAD),
      {OtpCT, OtpTag} = crypto:crypto_one_time_aead(
        chacha20_poly1305, Key, Nonce, PT, AAD, true
      ),
      DecOk = ecu_chacha20_poly1305:decrypt(Key, Nonce, CT, AAD, Tag) =:= {ok, PT},
      BadTag = flip_byte_at(Tag, 0),
      TamperReject = ecu_chacha20_poly1305:decrypt(Key, Nonce, CT, AAD, BadTag) =:= error,
      CT =:= OtpCT andalso Tag =:= OtpTag andalso DecOk andalso TamperReject
    end
  ).

prop_age_key_roundtrip() ->
  ?FORALL(
    Priv,
    binary(32),
    begin
      {ok, {Rec, Id}} = ecu_age:keypair_from_secret(Priv),
      {ok, Pub} = ecu_age:decode_recipient(Rec),
      {ok, DecPriv} = ecu_age:decode_identity(Id),
      {ok, Rec2} = ecu_age:encode_recipient(Pub),
      {ok, Id2} = ecu_age:encode_identity(DecPriv),
      DecPriv =:= Priv andalso Rec2 =:= Rec andalso Id2 =:= Id
    end
  ).

prop_age_roundtrip_and_nif() ->
  ?FORALL(
    {Pairs, PT},
    {non_empty(resize(3, list(gen_keypair()))), gen_payload()},
    begin
      Recipients = [R || {R, _} <- Pairs],
      Identities = [I || {_, I} <- Pairs],
      {ok, CT} = ecu_age:encrypt(Recipients, PT),
      ErlOk = lists:all(
        fun(Id) -> ecu_age:decrypt([Id], CT) =:= {ok, PT} end,
        Identities
      ),
      NifOk =
        case ecu_age_nif:is_available() of
          true ->
            NifDecOk = lists:all(
              fun(Id) -> ecu_age_nif:decrypt([Id], CT) =:= PT end,
              Identities
            ),
            RustCT = ecu_age_nif:encrypt(Recipients, PT),
            ErlDecRustOk = lists:all(
              fun(Id) -> ecu_age:decrypt([Id], RustCT) =:= {ok, PT} end,
              Identities
            ),
            NifDecOk andalso ErlDecRustOk;
          false ->
            true
        end,
      ErlOk andalso NifOk
    end
  ).

prop_age_reject_tampered_and_wrong_id() ->
  ?FORALL(
    {{Rec1, Id1}, {_Rec2, Id2}, PT, ByteIdx},
    {gen_keypair(), gen_keypair(), binary(), choose(0, 1024)},
    begin
      {ok, CT} = ecu_age:encrypt([Rec1], PT),
      WrongIdReject = ecu_age:decrypt([Id2], CT) =:= {error, no_matching_identity},
      BadCT = flip_byte_at(CT, ByteIdx),
      TamperReject =
        case ecu_age:decrypt([Id1], BadCT) of
          {error, _} -> true;
          _ -> false
        end,
      WrongIdReject andalso TamperReject
    end
  ).

prop_age_reject_invalid_keys() ->
  ?FORALL(
    BadRec,
    gen_invalid_recipient(),
    case ecu_age:decode_recipient(BadRec) of
      {error, _} -> true;
      _ -> false
    end
  ).

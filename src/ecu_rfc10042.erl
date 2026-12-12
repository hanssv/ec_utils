%%%-------------------------------------------------------------------
%%% @doc
%%% Pure-Erlang RFC 10042 Post-Quantum/Traditional Hybrid Key Exchange
%%% for SSH:
%%%   - `mlkem768nistp256-sha256' (ML-KEM-768 + NIST P-256 + SHA-256)
%%%   - `mlkem1024nistp384-sha384' (ML-KEM-1024 + NIST P-384 + SHA-384)
%%%   - `mlkem768x25519-sha256' (ML-KEM-768 + X25519 + SHA-256)
%%%
%%% Both compressed and uncompressed SEC1 peer points are accepted for
%%% P-256 and P-384. All ML-KEM keys use FIPS 203 Final key derivation.
%%%
%%% Reference:
%%%   RFC 10042: https://www.rfc-editor.org/rfc/rfc10042
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_rfc10042).

-typing([eqwalizer]).

-export([
  client_init/1,
  client_init/2,
  client_finish/2,
  server_exchange/2,
  server_exchange/3
]).

-type method() ::
  'mlkem768nistp256-sha256'
  | 'mlkem1024nistp384-sha384'
  | 'mlkem768x25519-sha256'.

-record(rfc10042_state, {
  method :: method(),
  dk :: binary(),
  ec_priv :: binary()
}).

-opaque client_state() :: #rfc10042_state{}.

-export_type([method/0, client_state/0]).

%% ===================================================================
%% Client / Initiator API
%% ===================================================================

-spec client_init(method()) -> {ok, binary(), client_state()} | {error, invalid_scalar}.
client_init(Method) ->
  KemD = ecu_compat:strong_rand_bytes(32),
  KemZ = ecu_compat:strong_rand_bytes(32),
  EcSeed =
    case Method of
      'mlkem768nistp256-sha256' ->
        {_, Priv} = ecu_p256:keypair(),
        Priv;
      'mlkem1024nistp384-sha384' ->
        {_, Priv} = ecu_p384:keypair(),
        Priv;
      'mlkem768x25519-sha256' ->
        {_, Priv} = ecu_ecdh:keypair(x25519),
        Priv
    end,
  client_init(Method, {KemD, KemZ, EcSeed}).

-spec client_init(method(), {<<_:256>>, <<_:256>>, binary()}) ->
  {ok, binary(), client_state()} | {error, invalid_scalar}.
client_init('mlkem768nistp256-sha256' = Method, {<<KemD:32/binary>>, <<KemZ:32/binary>>, EcSeed}) ->
  case ecu_p256:keypair_from_secret(EcSeed) of
    {ok, {EcPub, EcPriv}} ->
      {Ek, Dk} = ecu_ml_kem:keypair_from_seed_fips203(ml_kem_768, KemD, KemZ),
      {ok, <<Ek:1184/binary, EcPub:65/binary>>, #rfc10042_state{
        method = Method, dk = Dk, ec_priv = EcPriv
      }};
    {error, _} ->
      {error, invalid_scalar}
  end;
client_init('mlkem1024nistp384-sha384' = Method, {<<KemD:32/binary>>, <<KemZ:32/binary>>, EcSeed}) ->
  case ecu_p384:keypair_from_secret(EcSeed) of
    {ok, {EcPub, EcPriv}} ->
      {Ek, Dk} = ecu_ml_kem:keypair_from_seed_fips203(ml_kem_1024, KemD, KemZ),
      {ok, <<Ek:1568/binary, EcPub:97/binary>>, #rfc10042_state{
        method = Method, dk = Dk, ec_priv = EcPriv
      }};
    {error, _} ->
      {error, invalid_scalar}
  end;
client_init(
  'mlkem768x25519-sha256' = Method, {<<KemD:32/binary>>, <<KemZ:32/binary>>, <<EcSeed:32/binary>>}
) ->
  {EcPub, EcPriv} = ecu_ecdh:keypair_from_seed(x25519, EcSeed),
  {Ek, Dk} = ecu_ml_kem:keypair_from_seed_fips203(ml_kem_768, KemD, KemZ),
  {ok, <<Ek:1184/binary, EcPub:32/binary>>, #rfc10042_state{
    method = Method, dk = Dk, ec_priv = EcPriv
  }};
client_init(_, _) ->
  {error, invalid_scalar}.

-spec client_finish(client_state(), binary()) ->
  {ok, binary()} | {error, invalid_payload | invalid_point | small_order_point}.
client_finish(
  #rfc10042_state{method = 'mlkem768nistp256-sha256', dk = Dk, ec_priv = EcPriv},
  <<Ct:1088/binary, PeerEcPub/binary>>
) ->
  case ecu_p256:ecdh(EcPriv, PeerEcPub) of
    {ok, KCl} ->
      KPq = ecu_compat:mlkem_decaps(ml_kem_768, Dk, Ct),
      {ok, ecu_compat:hash(sha256, <<KPq/binary, KCl/binary>>)};
    {error, _} ->
      {error, invalid_point}
  end;
client_finish(
  #rfc10042_state{method = 'mlkem1024nistp384-sha384', dk = Dk, ec_priv = EcPriv},
  <<Ct:1568/binary, PeerEcPub/binary>>
) ->
  case ecu_p384:ecdh(EcPriv, PeerEcPub) of
    {ok, KCl} ->
      KPq = ecu_compat:mlkem_decaps(ml_kem_1024, Dk, Ct),
      {ok, ecu_compat:hash(sha384, <<KPq/binary, KCl/binary>>)};
    {error, _} ->
      {error, invalid_point}
  end;
client_finish(
  #rfc10042_state{method = 'mlkem768x25519-sha256', dk = Dk, ec_priv = EcPriv},
  <<Ct:1088/binary, PeerEcPub:32/binary>>
) ->
  try ecu_ecdh:compute_key(x25519, PeerEcPub, EcPriv) of
    KCl ->
      KPq = ecu_compat:mlkem_decaps(ml_kem_768, Dk, Ct),
      {ok, ecu_compat:hash(sha256, <<KPq/binary, KCl/binary>>)}
  catch
    error:small_order_point ->
      {error, small_order_point};
    _:_ ->
      {error, invalid_point}
  end;
client_finish(_, _) ->
  {error, invalid_payload}.

%% ===================================================================
%% Server / Responder API
%% ===================================================================

-spec server_exchange(method(), binary()) ->
  {ok, binary(), binary()}
  | {error, invalid_payload | invalid_point | invalid_kem_key | invalid_scalar | small_order_point}.
server_exchange(Method, QC) ->
  EcPriv =
    case Method of
      'mlkem768nistp256-sha256' ->
        {_, Priv} = ecu_p256:keypair(),
        Priv;
      'mlkem1024nistp384-sha384' ->
        {_, Priv} = ecu_p384:keypair(),
        Priv;
      'mlkem768x25519-sha256' ->
        {_, Priv} = ecu_ecdh:keypair(x25519),
        Priv
    end,
  server_exchange(Method, QC, EcPriv).

-spec server_exchange(method(), binary(), binary()) ->
  {ok, binary(), binary()}
  | {error, invalid_payload | invalid_point | invalid_kem_key | invalid_scalar | small_order_point}.
server_exchange('mlkem768nistp256-sha256', <<Ek:1184/binary, PeerEcPub/binary>>, EcSeed) ->
  case ecu_p256:keypair_from_secret(EcSeed) of
    {ok, {EcPub, EcPriv}} ->
      case ecu_p256:ecdh(EcPriv, PeerEcPub) of
        {ok, KCl} ->
          try ecu_compat:mlkem_encaps(ml_kem_768, Ek) of
            {KPq, Ct} ->
              K = ecu_compat:hash(sha256, <<KPq/binary, KCl/binary>>),
              {ok, <<Ct:1088/binary, EcPub:65/binary>>, K}
          catch
            _:_ -> {error, invalid_kem_key}
          end;
        {error, _} ->
          {error, invalid_point}
      end;
    {error, _} ->
      {error, invalid_scalar}
  end;
server_exchange('mlkem1024nistp384-sha384', <<Ek:1568/binary, PeerEcPub/binary>>, EcSeed) ->
  case ecu_p384:keypair_from_secret(EcSeed) of
    {ok, {EcPub, EcPriv}} ->
      case ecu_p384:ecdh(EcPriv, PeerEcPub) of
        {ok, KCl} ->
          try ecu_compat:mlkem_encaps(ml_kem_1024, Ek) of
            {KPq, Ct} ->
              K = ecu_compat:hash(sha384, <<KPq/binary, KCl/binary>>),
              {ok, <<Ct:1568/binary, EcPub:97/binary>>, K}
          catch
            _:_ -> {error, invalid_kem_key}
          end;
        {error, _} ->
          {error, invalid_point}
      end;
    {error, _} ->
      {error, invalid_scalar}
  end;
server_exchange('mlkem768x25519-sha256', <<Ek:1184/binary, PeerEcPub:32/binary>>, <<EcSeed:32/binary>>) ->
  {EcPub, EcPriv} = ecu_ecdh:keypair_from_seed(x25519, EcSeed),
  try ecu_ecdh:compute_key(x25519, PeerEcPub, EcPriv) of
    KCl ->
      try ecu_compat:mlkem_encaps(ml_kem_768, Ek) of
        {KPq, Ct} ->
          K = ecu_compat:hash(sha256, <<KPq/binary, KCl/binary>>),
          {ok, <<Ct:1088/binary, EcPub:32/binary>>, K}
      catch
        _:_ -> {error, invalid_kem_key}
      end
  catch
    error:small_order_point ->
      {error, small_order_point};
    _:_ ->
      {error, invalid_point}
  end;
server_exchange(_, _, _) ->
  {error, invalid_payload}.

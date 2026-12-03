%%%-------------------------------------------------------------------
%%% @doc
%%% Optional reference NIF for PQXDH (X25519 + XEdDSA + ML-KEM + HKDF-SHA512).
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_pqxdh_nif).

-export([
  is_available/0,
  is_loaded/0,
  xeddsa_sign/2,
  xeddsa_verify/3,
  pqxdh_initiate/9,
  pqxdh_respond/9
]).
-export([init/0]).

-on_load(init/0).

-define(APPNAME, ec_utils).
-define(LIBNAME, ecu_pqxdh_nif).

init() ->
  PrivDir =
    case code:priv_dir(?APPNAME) of
      {error, bad_name} ->
        case code:which(?MODULE) of
          Filename when is_list(Filename) ->
            filename:join([filename:dirname(Filename), "..", "priv"]);
          _ ->
            "priv"
        end;
      Dir ->
        Dir
    end,
  SoPath = filename:join(PrivDir, ?LIBNAME),
  case filelib:is_file(SoPath ++ ".so") orelse filelib:is_file(SoPath ++ ".dylib") of
    true ->
      case erlang:load_nif(SoPath, 0) of
        ok -> ok;
        _Err -> ok
      end;
    false ->
      ok
  end.

%% @doc Returns true if the optional PQXDH reference NIF is compiled and loaded.
-spec is_available() -> boolean().
is_available() ->
  try
    is_loaded()
  catch
    _:_ -> false
  end.

is_loaded() ->
  erlang:nif_error(not_loaded).

xeddsa_sign(_PrivKey, _Msg) ->
  erlang:nif_error(not_loaded).

xeddsa_verify(_PubKey, _Msg, _Sig) ->
  erlang:nif_error(not_loaded).

pqxdh_initiate(
  _Suite,
  _AliceIKPriv,
  _BobIKPub,
  _BobSPKPub,
  _BobSPKSig,
  _BobPQPK,
  _BobPQPKSig,
  _OptBobOPKPub,
  _Info
) ->
  erlang:nif_error(not_loaded).

pqxdh_respond(
  _Suite,
  _BobIKPriv,
  _BobSPKPriv,
  _OptBobOPKPriv,
  _BobPQSK,
  _AliceIKPub,
  _AliceEKPub,
  _CT,
  _Info
) ->
  erlang:nif_error(not_loaded).

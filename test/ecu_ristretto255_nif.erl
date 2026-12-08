%%%-------------------------------------------------------------------
%%% @doc
%%% Optional reference NIF wrapping `curve25519-dalek` for ristretto255 (RFC 9496).
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_ristretto255_nif).

-export([
  is_available/0,
  is_loaded/0,
  decode_valid/1,
  from_uniform_bytes/1,
  hash_from_bytes/1,
  add/2,
  scalar_mul/2,
  scalar_mul_base/1
]).
-export([init/0]).

-on_load(init/0).

-define(APPNAME, ec_utils).
-define(LIBNAME, ecu_ristretto255_nif).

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

%% @doc Returns true if the optional ristretto255 reference NIF is compiled and loaded.
-spec is_available() -> boolean().
is_available() ->
  try
    is_loaded()
  catch
    _:_ -> false
  end.

is_loaded() ->
  erlang:nif_error(not_loaded).

decode_valid(_Bytes) ->
  erlang:nif_error(not_loaded).

from_uniform_bytes(_Bytes64) ->
  erlang:nif_error(not_loaded).

hash_from_bytes(_Msg) ->
  erlang:nif_error(not_loaded).

add(_A, _B) ->
  erlang:nif_error(not_loaded).

scalar_mul(_ScalarLE, _Point) ->
  erlang:nif_error(not_loaded).

scalar_mul_base(_ScalarLE) ->
  erlang:nif_error(not_loaded).

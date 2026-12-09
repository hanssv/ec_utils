%%%-------------------------------------------------------------------
%%% @doc
%%% Optional reference NIF wrapping the Rust `age` crate (str4d/rage).
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_age_nif).

-export([
  is_available/0,
  is_loaded/0,
  generate_x25519/0,
  generate_pq/0,
  encrypt/2,
  decrypt/2
]).
-export([init/0]).

-on_load(init/0).

-define(APPNAME, ec_utils).
-define(LIBNAME, ecu_age_nif).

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

%% @doc Returns true if the optional age reference NIF is compiled and loaded.
-spec is_available() -> boolean().
is_available() ->
  try
    is_loaded()
  catch
    _:_ -> false
  end.

is_loaded() ->
  erlang:nif_error(not_loaded).

generate_x25519() ->
  erlang:nif_error(not_loaded).

generate_pq() ->
  erlang:nif_error(not_loaded).

encrypt(_Recipients, _Plaintext) ->
  erlang:nif_error(not_loaded).

decrypt(_Identities, _Ciphertext) ->
  erlang:nif_error(not_loaded).

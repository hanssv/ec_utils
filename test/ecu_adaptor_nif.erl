%%%-------------------------------------------------------------------
%%% @doc
%%% Optional reference NIF wrapping the Rust `schnorr_fun` crate (BIP-340 adaptor signatures).
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_adaptor_nif).

-export([
  is_available/0,
  is_loaded/0,
  pre_sign/3,
  pre_verify/6,
  adapt/4,
  extract/5
]).
-export([init/0]).

-on_load(init/0).

-define(APPNAME, ec_utils).
-define(LIBNAME, ecu_adaptor_nif).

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

%% @doc Returns true if the optional Schnorr adaptor reference NIF is compiled and loaded.
-spec is_available() -> boolean().
is_available() ->
  try
    is_loaded()
  catch
    _:_ -> false
  end.

is_loaded() ->
  erlang:nif_error(not_loaded).

pre_sign(_SecKey, _EncPK, _Msg) ->
  erlang:nif_error(not_loaded).

pre_verify(_PKXOnly, _EncPK, _Msg, _R, _SHat, _NeedsNegation) ->
  erlang:nif_error(not_loaded).

adapt(_DecKey, _R, _SHat, _NeedsNegation) ->
  erlang:nif_error(not_loaded).

extract(_EncPK, _R, _SHat, _NeedsNegation, _Sig) ->
  erlang:nif_error(not_loaded).

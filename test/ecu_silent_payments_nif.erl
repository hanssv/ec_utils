%%%-------------------------------------------------------------------
%%% @doc
%%% Optional reference NIF wrapping the Rust `silentpayments` crate (BIP-352).
%%% @end
%%%-------------------------------------------------------------------
-module(ecu_silent_payments_nif).

-export([
  is_available/0,
  is_loaded/0,
  encode_address/3,
  decode_address/1,
  create_label/4,
  create_outputs/3,
  scan_outputs/7
]).
-export([init/0]).

-on_load(init/0).

-define(APPNAME, ec_utils).
-define(LIBNAME, ecu_silent_payments_nif).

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

%% @doc Returns true if the optional BIP-352 reference NIF is compiled and loaded.
-spec is_available() -> boolean().
is_available() ->
  try
    is_loaded()
  catch
    _:_ -> false
  end.

is_loaded() ->
  erlang:nif_error(not_loaded).

encode_address(_ScanPK, _SpendPK, _Network) ->
  erlang:nif_error(not_loaded).

decode_address(_Addr) ->
  erlang:nif_error(not_loaded).

create_label(_ScanSK, _SpendPK, _M, _Network) ->
  erlang:nif_error(not_loaded).

create_outputs(_InputKeys, _Outpoints, _Recipients) ->
  erlang:nif_error(not_loaded).

scan_outputs(_ScanSK, _SpendPK, _LabelsM, _InputPKs, _Outpoints, _OutputsXOnly, _Network) ->
  erlang:nif_error(not_loaded).

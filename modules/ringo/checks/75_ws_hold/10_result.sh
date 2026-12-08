# shellcheck shell=bash
# Считаем максимальное время одной сессии. Закрытие после отказа в авторизации ограничивает измерение.

[[ -n "${WS_PID:-}" ]] || return 0
while kill -0 "$WS_PID" 2>/dev/null; do
  (( SECONDS - WS_T0 > WS_HOLD + 30 )) && { kill "$WS_PID" 2>/dev/null; break; }
  prog "\r\033[K   %sудержание websocket…%s" "$D" "$N"
  sleep 1
done
wait "$WS_PID" 2>/dev/null || true
clear_line
WS_PID=""

ws_n=0; ws_max=0; ws_auth=0; ws_cur_auth=0; ws_open=0; ws_ping=0; ws_bad=0
while read -r event _ reason seconds ping; do
  case "$event" in
    start) ws_cur_auth=0; ws_open=0 ;;
    open) ws_open=1 ;;
    ns) [[ "$reason" == error ]] && ws_cur_auth=1 ;;
    end)
      [[ "$seconds" =~ ^[0-9]+$ && "$ping" =~ ^[0-9]+$ ]] || continue
      ((ws_n++))
      (( ws_open && seconds > ws_max )) && ws_max=$seconds
      (( ws_open )) && ws_ping=$((ws_ping + ping))
      if (( ws_cur_auth )) && [[ "$reason" == close:* || "$reason" == disconnect ]]; then
        ((ws_auth++))
      elif [[ "$reason" != done ]] || (( ! ws_open )); then
        ((ws_bad++))
      fi ;;
  esac
done <"$WS_LOG"

det_new "Socket.IO: удержание соединения"
det_kv "Длительность наблюдения" "$WS_HOLD с"
det_kv "Сессии" "$ws_n"
det_kv "Самая длинная сессия" "$ws_max с"
det_kv "Ping" "$ws_ping"
det_sec "События"; det_file "$WS_LOG" 4000
if (( ws_bad || ! ws_n )); then
  printf "   %s удержание WebSocket не подтверждено; самая длинная сессия %d с\n" "$(badge WARN)" "$ws_max"
  count WARN "удержание websocket не подтверждено — проверьте события в подробностях"
elif (( ws_auth || ws_max + 1 < WS_HOLD || ! ws_ping )); then
  printf "   %s WebSocket: самая длинная сессия %d с за %d с наблюдения, проба без авторизации агента\n" "$(badge INFO)" "$ws_max" "$WS_HOLD"
  count INFO
else
  printf "   %s транспорт WebSocket держался %d с, получено ping: %d\n" "$(badge OK)" "$ws_max" "$ws_ping"
  count OK
fi
det_ref

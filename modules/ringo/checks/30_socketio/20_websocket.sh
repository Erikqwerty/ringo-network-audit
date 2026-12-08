# shellcheck shell=bash
# Проверяем TLS и переход на WebSocket. Авторизацию агента подтверждают его журналы.

prog "   %s…%s" "$D" "$N"
ws_url="$HOST/socket.io/?EIO=${EIO:-4}&transport=websocket"
ws_headers=(-H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13"
            -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")
wscode=$(curl -q -s -m 5 --http1.1 "${ws_headers[@]}" -o /dev/null -D "$TMP.ws" -w '%{http_code}' -- "$ws_url" 2>/dev/null)
det_new "Socket.IO: WebSocket upgrade"
det_cmd curl -q -sS -m 5 --http1.1 "${ws_headers[@]}" "$ws_url"
det_kv "Код ответа" "${wscode:-000}"
clear_line
if [[ "$wscode" == 101 ]] && awk '
  { sub(/\r$/, ""); lower = tolower($0) }
  lower == "upgrade: websocket" { upgrade = 1 }
  lower ~ /^connection: *([^,]*, *)*upgrade(,|$)/ { connection = 1 }
  tolower($1) == "sec-websocket-accept:" && $2 == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" { accept = 1 }
  END { exit !(upgrade && connection && accept) }
' "$TMP.ws"; then
  printf "   %s WebSocket upgrade (HTTP 101) — транспорт открыт\n" "$(badge OK)"; count OK
else
  printf "   %s WebSocket upgrade не прошёл (HTTP %s) — проверьте TLS и Upgrade/Connection\n" "$(badge FAIL)" "${wscode:-000}"
  count FAIL "socket.io: websocket upgrade не прошёл"
fi
det_ref

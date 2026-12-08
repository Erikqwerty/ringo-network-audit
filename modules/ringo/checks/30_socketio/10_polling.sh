# shellcheck shell=bash
# Проверяем HTTP 200 и пакет открытия Engine.IO. Идентификатор сессии остаётся во временном файле.

prog "   %s…%s" "$D" "$N"
EIO=""
det_new "Socket.IO: polling-handshake"
for e in 4 3; do
  sio_url="$HOST/socket.io/?EIO=$e&transport=polling"
  sio_code=$(curl -q -s -m 10 -o "$TMP.sio" -w '%{http_code}' -- "$sio_url" 2>/dev/null)
  det_sec "Попытка EIO=$e"
  det_cmd curl -q -s -m 10 "$sio_url"
  det_kv "Ответ" "HTTP ${sio_code:-000}"
  if [[ "$sio_code" == 200 ]] && perl -MJSON::PP=decode_json -0777 -e '
    my $reply = <> // "";
    exit 1 unless $reply =~ /\A(?:[0-9]+:)?0(\{.*?\})(?=\z|[0-9]+:|\x1e)/s;
    my $value = eval { decode_json($1) };
    exit !(ref($value) eq "HASH" && ($value->{sid} // "") ne "" && ($value->{pingInterval} // 0) > 0);
  ' "$TMP.sio"; then
    EIO=$e; break
  fi
done
clear_line
if [[ -n "$EIO" ]]; then
  printf "   %s polling-handshake EIO=%s — транспорт отвечает\n" "$(badge OK)" "$EIO"; count OK
else
  printf "   %s polling-handshake не прошёл (последний ответ HTTP %s)\n" "$(badge FAIL)" "${sio_code:-000}"
  count FAIL "socket.io: polling-handshake не прошёл"
fi
det_ref

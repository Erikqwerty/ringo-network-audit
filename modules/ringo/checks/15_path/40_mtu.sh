# shellcheck shell=bash
# MTU и PMTUD: доходят ли полноразмерные пакеты. На VPN, GRE, PPPoE путь уже, чем интерфейс; если ICMP
# «need fragmentation» режется, отправитель об этом не узнаёт — TCP-рукопожатие проходит, а большой ответ
# (цепочка сертификатов, профиль, пакет агента) зависает. Классическая «чёрная дыра».
# Как проверяется:
#   1) ping с запретом фрагментации (DF) — наибольший пакет, который доходит (если ICMP не закрыт);
#   2) приём 128 КБ по TLS (GET /agent/bundle);
#   3) если передача встала — повтор с уменьшенным MSS: с каким размером сегмента она проходит.
# Итог: OK — большие передачи проходят; FAIL — встают, а с меньшим MSS идут (чёрная дыра MTU);
#       WARN — встают при любом MSS, MTU пути меньше интерфейса при сбое передачи;
#       INFO — ICMP закрыт, MTU пути меньше интерфейса (но передачи проходят — PMTUD / MSS clamping работают).
[[ "$HOST" == https://* && -n "${SRV_IP:-}" ]] || return 0

MTU_BYTES=131072
IF_MTU=""
if [[ -n "$RIF" ]]; then
  IF_MTU=$(ifconfig "$RIF" 2>/dev/null | sed -nE 's/.*mtu ([0-9]+).*/\1/p' | head -1)
  [[ -z "$IF_MTU" && -r "/sys/class/net/$RIF/mtu" ]] && IF_MTU=$(cat "/sys/class/net/$RIF/mtu")
fi

# ping с DF: размер данных ICMP (пакет = данные + 28) -> 0, если дошёл (две попытки: разовая потеря — не ответ)
ping_df() {
  local k
  for k in 1 2; do
    if [[ "$(uname -s)" == Darwin ]]; then ping -D -n -c 1 -t 2 -s "$1" "$SRV_IP" >/dev/null 2>&1 && return 0
    else ping -M do -n -c 1 -W 2 -s "$1" "$SRV_IP" >/dev/null 2>&1 && return 0; fi
  done
  return 1
}
# Приём данных с заданным MSS (0 — по умолчанию).
MTU_PY="$(safe_python)"; MTU_DOWN_PATH="/agent/bundle"
big_download() {
  local mss="$1" out rc b t c ms
  if [[ -n "$MTU_PY" ]]; then
    "$MTU_PY" "$MOD_DIR/lib/mss_probe.py" "$HN" "$SRV_IP" "$SRV_PORT" "$MTU_DOWN_PATH" "$mss" "$MTU_BYTES" 6 2>/dev/null || echo "err tcp python"
    return
  fi
  out=$(curl -s -m 30 --speed-time 6 --speed-limit 1 -r "0-$((MTU_BYTES - 1))" --resolve "$HN:$SRV_PORT:$SRV_IP" \
        -o /dev/null -w '%{size_download} %{time_total} %{http_code}' "https://$HN:$SRV_PORT$MTU_DOWN_PATH" 2>/dev/null); rc=$?
  read -r b t c <<<"${out:-0 0 000}"
  b="${b%.*}"; ms=$(awk -v x="$t" 'BEGIN{printf "%d", x*1000}')
  if (( rc == 28 )); then echo "stall $b recv"
  elif (( rc != 0 )); then echo "err tcp curl rc=$rc"
  elif [[ "$c" =~ ^20[06]$ ]] && (( b >= MTU_BYTES )); then echo "ok $b $ms $c -"
  else echo "short $b $ms $c -"; fi
}
xfer_txt() { # строка результата -> по-русски
  local r b ms c x; read -r r b ms c x <<<"$1"
  case "$r" in
    ok)    echo "прошло $((b / 1024)) КБ за $ms мс (HTTP $c)" ;;
    short) echo "получено $b Б из $MTU_BYTES Б (HTTP $c)" ;;
    stall) case "$ms" in tls) echo "встало на TLS-рукопожатии" ;; *) echo "встало на $((b / 1024)) КБ — данные перестали идти" ;; esac ;;
    *)     echo "соединение не установлено: ${1#err }" ;;
  esac
}

# ---- 1) ICMP ----
prog "   %sMTU: ping с запретом фрагментации…%s" "$D" "$N"
PMTU=""; ICMP_OK=0
if ping_df 56; then
  ICMP_OK=1
  hi=$(( ${IF_MTU:-1500} - 28 ))
  if ping_df "$hi"; then PMTU=$(( hi + 28 ))
  else
    lo=56
    while (( hi - lo > 4 )); do
      mid=$(( (lo + hi) / 2 ))
      if ping_df "$mid"; then lo=$mid; else hi=$mid; fi
    done
    PMTU=$(( lo + 28 ))
  fi
fi

# ---- 2) Приём с MSS по умолчанию ----
prog "\r\033[K   %sMTU: 128 КБ от сервера…%s" "$D" "$N"
DOWN=$(big_download 0)

# ---- 3) Повтор только при остановке передачи ----
DOWN_MSS=""; DOWN_LOG=""
if [[ "$DOWN" == stall* && -n "$MTU_PY" && "$(uname -s)" == Linux ]]; then
  prog "\r\033[K   %sMTU: подбор MSS для приёма…%s" "$D" "$N"
  for m in 1360 1300 1200 1000 800 536; do
    res=$(big_download "$m")
    DOWN_LOG="$DOWN_LOG"$'\n'"MSS $m: $(xfer_txt "$res")"
    if [[ "$res" == ok*" pre" ]]; then DOWN_MSS="$m"; break; fi
  done
fi
clear_line

mtu_det_common() {
  det_kv "Интерфейс" "${RIF:-?}, MTU ${IF_MTU:-?}"
  det_kv "MTU пути по ICMP" "$( ((ICMP_OK)) && echo "$PMTU (наибольший пакет с DF, который дошёл)" || echo "не измерен — ICMP до сервера закрыт")"
}

# строка ICMP
det_new "MTU пути: ping с запретом фрагментации"
det_kv "Как проверяется" "ping с флагом DF (не фрагментировать) и разным размером — ищется наибольший пакет, который доходит до $SRV_IP"
if [[ "$(uname -s)" == Darwin ]]; then det_cmd ping -D -n -c 1 -t 2 -s "$(( ${PMTU:-1500} - 28 ))" "$SRV_IP"
else det_cmd ping -M do -n -c 1 -W 2 -s "$(( ${PMTU:-1500} - 28 ))" "$SRV_IP"; fi
mtu_det_common
det_text "Пакет = данные ping + 28 байт заголовков. MTU пути меньше интерфейса — по дороге туннель (VPN, GRE, PPPoE)."
if (( ! ICMP_OK )); then
  printf "   %s MTU пути: ICMP до сервера закрыт — по ping не измерить, проверьте приём данных ниже\n" "$(badge INFO)"; count INFO
elif [[ -n "$IF_MTU" ]] && (( PMTU < IF_MTU )); then
  if [[ "$DOWN" != stall* ]]; then
    printf "   %s MTU пути %d меньше MTU интерфейса %d — проверьте настройки туннеля, если используется%s\n" "$(badge INFO)" "$PMTU" "$IF_MTU" "$N"; count INFO
  else
    printf "   %s MTU пути %d меньше MTU интерфейса %d, а большие передачи встают%s\n" "$(badge WARN)" "$PMTU" "$IF_MTU" "$N"
    count WARN "MTU пути $PMTU меньше MTU интерфейса $IF_MTU"
  fi
else
  printf "   %s MTU пути %d %s(равен MTU интерфейса)%s\n" "$(badge OK)" "$PMTU" "$D" "$N"; count OK
fi
det_ref

det_new "MTU: большая передача — приём от сервера"
det_kv "Как проверяется" "$((MTU_BYTES / 1024)) КБ по TLS напрямую на $SRV_IP"
det_cmd curl -s -r "0-$((MTU_BYTES - 1))" --resolve "$HN:$SRV_PORT:$SRV_IP" -o /dev/null "https://$HN:$SRV_PORT$MTU_DOWN_PATH"
mtu_det_common
det_kv "MSS по умолчанию" "$(xfer_txt "$DOWN")"
if [[ -n "$DOWN_LOG" ]]; then det_sec "Подбор MSS"; det_text "${DOWN_LOG#$'\n'}"; fi
if [[ "$DOWN" == ok* ]]; then
  printf "   %s приём от сервера: %s\n" "$(badge OK)" "$(xfer_txt "$DOWN")"; count OK
elif [[ -n "$DOWN_MSS" ]]; then
  printf "   %s приём от сервера: %s, с MSS %d проходит%s\n" "$(badge FAIL)" "$(xfer_txt "$DOWN")" "$DOWN_MSS" "$N"
  count FAIL "чёрная дыра MTU: приём от сервера встаёт, с MSS $DOWN_MSS проходит"
elif [[ "$DOWN" == short* ]]; then
  printf "   %s приём от сервера: %s — недостаточно данных для оценки MTU\n" "$(badge INFO)" "$(xfer_txt "$DOWN")"; count INFO
else
  printf "   %s приём от сервера: %s%s\n" "$(badge WARN)" "$(xfer_txt "$DOWN")" "$N"
  count WARN "приём от сервера: большая передача не прошла"
fi
det_ref

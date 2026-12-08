# shellcheck shell=bash
# GET-запросы диагностики. Набор операций API используется только для необязательных проверок.

ROWS=()
N_PROBED=0; N_503=0; WAF_BLOCK_COUNT=0
SLOW_MS=1000
CUR_GROUP=""
N_TOTAL=${#ENDPOINTS[@]}; i=0
for row in "${ENDPOINTS[@]}"; do
  IFS='|' read -r method path _ group public note <<<"$row"
  ((i++))
  if [[ "$group" != "$CUR_GROUP" ]]; then
    echo " ${BD}${B}▸ $group${N}"
    CUR_GROUP="$group"
  fi
  op="$method ${path%%\?*}"
  if [[ "$method" != GET ]] || { optional_endpoint "$path" && ! api_has "$op"; }; then
    printf "   %s %-4s %-28s —  проверка не применяется к выбранной схеме API\n" "$(badge INFO)" "$method" "$path"
    count INFO; ROWS+=("$op|—|—"); continue
  fi

  prog "   %s(%d/%d)%s %-4s %-28s %s…%s" "$D" "$i" "$N_TOTAL" "$N" "$method" "$path" "$D" "$N"
  probe_retry "$path"
  code="$CODE"; size="$SIZE"; ms="$MS"; stub="$STUB"; first="$FIRST"; tf=$(ttfb)
  save_resp "$method $path" "$code"
  det_new "$method $path — $note"; det_probe
  clear_line

  endpoint_verdict
  if [[ -n "$first" ]]; then
    ((FLAKY_CNT++))
    [[ "$status" == FAIL ]] || status=WARN
    verdict="$verdict. Первая попытка: $(net_hint $(stub_rc "$first"))"
  fi
  det_probe_verdict "$stub" "$tf" "$ms"
  if [[ "$stub" == waf-block ]]; then
    ((WAF_BLOCK_COUNT++))
    det_waf_trace
  fi
  if [[ "$code" != 000 ]] && (( tf > SLOW_MS )); then
    det_kv "Медленный ответ" "первый байт через $tf мс"
  fi
  count "$status" "$op — $verdict"
  [[ "$stub" == haproxy* ]] && SEEN_HAPROXY=1
  [[ "$stub" == nginx ]] && SEEN_NGINX=1
  ROWS+=("$op|$code|$size")
  ((N_PROBED++)); [[ "$code" == 503 ]] && ((N_503++))

  printf "   %s %-4s %-28s %s%3s%s  %s%6sB %4sms%s  %s%s%s\n" \
    "$(badge "$status")" "$method" "$path" "$BD" "$code" "$N" "$D" "$size" "$ms" "$N" "$D" "$verdict" "$N"
  det_ref
done

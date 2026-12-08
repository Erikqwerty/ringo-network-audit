# shellcheck shell=bash
# Поиск контрольного маркера и интерпретация двух GET-запросов одной пары.

waf_canary_marker() {
  awk '
    {
      line = tolower($0)
      if (line ~ /^< http\//) marked = 0
      if (line ~ /^< x-ringo-audit-canary:[[:blank:]]*blocked[[:space:]]*$/) marked = 1
    }
    END { exit !marked }
  ' "$TMP.v"
}

waf_canary_result() { # базовый код, его маркер, контрольный код, его маркер
  local baseline="$1" baseline_marker="$2" control="$3" control_marker="$4"
  WAF_STATUS=INFO
  if [[ "$baseline" != 200 || "$baseline_marker" == 1 ]]; then
    WAF_VERDICT="базовый запрос дал HTTP $baseline или контрольный маркер — результат не определён"
  elif [[ "$control" == 403 && "$control_marker" == 1 ]]; then
    WAF_STATUS=OK
    WAF_VERDICT="HTTP 403 и контрольный маркер WAF получены"
  else
    WAF_STATUS=WARN
    WAF_VERDICT="контрольное правило WAF не подтверждено (HTTP $control) — сверьте журнал и настройку маркера"
  fi
}

det_waf_trace() {
  local support_id
  det_kv "Время UTC" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  support_id=$(head -c 8192 "$TMP" | LC_ALL=C grep -Eoi 'support id:[[:blank:]]*[[:alnum:]-]{1,64}' | head -1)
  [[ -z "$support_id" ]] || det_kv "Идентификатор WAF" "${support_id#*:}"
}

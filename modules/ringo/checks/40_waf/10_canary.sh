# shellcheck shell=bash
# По запросу проверяем одно контрольное правило WAF двумя GET к /enroll.

(( WAF_CHECK && ! WAF_DISABLED )) || return 0

echo
printf " ${BD}${B}▸ WAF: контрольное правило${N}\n"
det_new "WAF: контрольное правило GET /enroll"

read -r waf_base _ _ _ <<<"$(probe /enroll)"
waf_base_marker=0; waf_canary_marker && waf_base_marker=1
det_probe
det_kv "Базовый запрос" "HTTP $waf_base"

waf_control="—"; waf_control_marker=0
if [[ "$waf_base" == 200 && "$waf_base_marker" == 0 ]]; then
  read -r waf_control _ _ _ <<<"$(probe /enroll waf-canary)"
  waf_canary_marker && waf_control_marker=1
  det_probe
  det_waf_trace
fi

waf_canary_result "$waf_base" "$waf_base_marker" "$waf_control" "$waf_control_marker"
det_kv "Вывод" "$WAF_VERDICT"
printf "   %s %s\n" "$(badge "$WAF_STATUS")" "$WAF_VERDICT"
count "$WAF_STATUS" "$WAF_VERDICT"
det_ref

#!/usr/bin/env bash
# tests/run.sh — быстрые проверки без сети: синтаксис всех скриптов и юнит-тесты функций.
# Запуск: ./tests/run.sh   (код возврата 0 — всё прошло)
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIX="$ROOT/tests/fixtures"
PASS=0; FAILS=0
ok()   { ((PASS++)); printf '  ok   %s\n' "$1"; }
bad()  { ((FAILS++)); printf '  FAIL %s\n' "$1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }   # описание, условие

echo "▸ синтаксис (bash -n)"
while IFS= read -r f; do
  if bash -n "$f" 2>/dev/null; then ((PASS++)); else bad "bash -n ${f#$ROOT/}"; bash -n "$f"; fi
done < <(find "$ROOT" -name '*.sh' -not -path '*/results/*')
echo "  проверено файлов: $PASS"
# python-помощники (mss_probe.py, ws_hold.py) — синтаксис без запуска
py="$(command -v python3 || true)"
if [[ -n "$py" ]]; then
  for f in "$ROOT"/modules/*/lib/*.py; do
    if "$py" -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$f" 2>/dev/null; then ok "python: ${f#$ROOT/}"; else bad "python: ${f#$ROOT/}"; fi
  done
fi
# bash 3.2 склеивает байты UTF-8 с именем переменной, если «»/кириллица идут вплотную к ней → unbound variable.
bad_vars=$(find "$ROOT" -name '*.sh' -not -path '*/results/*' -exec env LC_ALL=C grep -nE '\$[A-Za-z_][A-Za-z0-9_]*[^ -~]' {} + 2>/dev/null)
if [[ -z "$bad_vars" ]]; then ok "переменные перед кириллицей — в \${…}"; else bad "переменные перед кириллицей без \${…}:"; echo "$bad_vars"; fi
# файл проверки читается сам по себе: вторая строка — шапка «что проверяется и почему»
no_head=$(for f in "$ROOT"/modules/*/checks/*/*.sh; do sed -n 2p "$f" | grep -q '^# ' || echo "${f#$ROOT/}"; done)
if [[ -z "$no_head" ]]; then ok "у каждого файла проверки — шапка-комментарий"; else bad "файлы проверок без шапки:"; echo "$no_head"; fi
if command -v shellcheck >/dev/null 2>&1; then
  echo "▸ shellcheck (ошибки)"
  find "$ROOT" -name '*.sh' -not -path '*/results/*' -print0 | xargs -0 shellcheck -S error -x && ok "shellcheck" || bad "shellcheck"
fi

echo "▸ lib/ui.sh"
(
  . "$ROOT/lib/ui.sh"
  count OK; count WARN "w1"; count FAIL "f1"; count FAIL
  [[ "$OK_CNT $WARN_CNT $FAIL_CNT ${#FAIL_LIST[@]} ${WARN_LIST[0]}" == "1 1 2 1 w1" ]]
) && ok "count: счётчики и подписи" || bad "count: счётчики и подписи"

echo "▸ lib/ui.sh + lib/remedies.tsv: что делать"
(
  OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
  ROOT="$ROOT"; . "$ROOT/lib/ui.sh"; . "$ROOT/lib/detail.sh"
  check "remedy_of: неполная цепочка → fullchain" '[[ "$(remedy_of "неполная цепочка сертификатов (нет «R3»)")" == *fullchain* ]]'
  check "remedy_of: эндпоинт по вердикту" '[[ "$(remedy_of "PUT /mdm/checkin — 404 как на несуществующем пути — проверьте маршрут на прокси")" == *location* ]]'
  check "remedy_of: websocket рвётся → proxy_read_timeout" '[[ "$(remedy_of "websocket агента рвётся через 30 с — таймаут прокси или балансировщика")" == *proxy_read_timeout* ]]'
  check "remedy_of: чёрная дыра MTU → MSS clamping" '[[ "$(remedy_of "чёрная дыра MTU: приём от сервера встаёт, с MSS 1300 проходит")" == *clamp* ]]'
  check "remedy_of: Apple APNs" '[[ "$(remedy_of "Push на устройства: APNs недоступен (5223 и 443) — устройства не получат MDM-команды")" == *5223* ]]'
  check "remedy_of: без правила — пусто" '[[ -z "$(remedy_of "закрыт снаружи (рекомендация соблюдена)")" ]]'
  bad_re=$(awk -F'\t' '!/^#/ && NF && NF != 2 {print NR": "$0}' "$ROOT/lib/remedies.tsv")
  check "remedies.tsv: в каждой строке правило и действие через TAB" '[[ -z "$bad_re" ]]'
  TTY_OUT=0; detail_init "$OUT" ringo
  det_new "Проверка"; det_kv "Как проверяется" "x"; count FAIL "неполная цепочка сертификатов (нет «R3»)"; count FAIL "неполная цепочка сертификатов (нет «R3»)"
  check "count FAIL: «Что делать» — второй строкой подробностей, один раз" \
    '[[ "$(sed -n 2p "$DET")" == "= Что делать: "*fullchain* && $(grep -c "^= Что делать" "$DET") == 1 ]]'
  exit "$FAILS"
); r=$?; FAILS=$((FAILS + r))

echo "▸ lib/util.sh: числа не зависят от локали"
if locale -a 2>/dev/null | grep -qi '^ru_RU.UTF-8$'; then
  r=$(LC_ALL=ru_RU.UTF-8 bash -c '. "$1/lib/util.sh"; echo "1 14:36:23.421668" | awk "{split(\$2,a,\":\"); printf \"%.1f\", a[3]*1000}"' _ "$ROOT")
  check "ru_RU: awk читает и печатает дробные с точкой (RTT из pcap)" '[[ "$r" == 23421.7 ]]'
else
  echo "  —    локали ru_RU.UTF-8 нет в системе, проверка пропущена"
fi

echo "▸ modules/ringo/lib (без сети)"
(
  . "$ROOT/lib/util.sh"
  for f in "$ROOT"/modules/ringo/lib/*.sh; do . "$f"; done
  # схемы — урезанные фикстуры: настоящие swagger Ringo в репозиторий не кладём (копятся в schemas/ сами)
  SCHEMA_DIR="$FIX/schemas"
  TMP="$FIX/nest_route_missing.json"
  check "app_msg: message-строка" '[[ "$(app_msg)" == "Cannot PUT /agent/checkin" ]]'
  check "route_missing: «Cannot PUT» — маршрута нет" 'route_missing'
  TMP="$FIX/nest_validation.json"
  check "app_msg: message-массив" '[[ "$(app_msg)" == Request_type* ]]'
  check "route_missing: ошибка валидации — маршрут есть" '! route_missing'
  check "name_ok: точное имя и wildcard на один уровень" 'name_ok a.example.com "*.example.com" && name_ok example.com "example.com" && ! name_ok a.b.example.com "*.example.com" && ! name_ok example.com "*.example.com"'
  check "заглушки прокси распознаются" 'grep -Eqi "$PLACEHOLDER_RE" <<<"letsencrypt-nginx-proxy-companion" && grep -Eqi "$PLACEHOLDER_RE" <<<"TRAEFIK DEFAULT CERT" && ! grep -Eqi "$PLACEHOLDER_RE" <<<"mdm.example.com"'
  check "net_hint: таймаут на TLS" '[[ "$(net_hint 28 tls)" == *ServerHello* ]]'
  check "stub_rc: разбор сигнатуры" '[[ "$(stub_rc curl-rc28:tls)" == "28 tls" ]]'
  check "swagger_label" '[[ "$(swagger_label x/swagger_2.4.4.json)" == 2.4.4 ]]'
  OPS3="$(swagger_ops "$SCHEMA_DIR/swagger_3.x.json")"; OPS2="$(swagger_ops "$SCHEMA_DIR/swagger_2.4.4.json")"
  check "swagger_ops: 3.x содержит PUT /agent/checkin" 'grep -qFx "PUT /agent/checkin" <<<"$OPS3"'
  check "swagger_ops: 2.4.4 без PUT /agent/checkin" '! grep -qFx "PUT /agent/checkin" <<<"$OPS2"'
  check "swagger_ops: оба метода /scep" '[[ $(grep -c " /scep$" <<<"$OPS3") == 2 ]]'
  API_OPS="$OPS2"
  check "api_has: метод и путь" 'api_has "PUT /mdm/checkin" && ! api_has "PUT /agent/connect"'
  API_RESP="$(swagger_responses "$SCHEMA_DIR/swagger_3.x.json")"
  SCHEMA_DIR="$ROOT/schemas"   # known_responses.tsv — настоящая, она в репозитории
  check "resp_explain: известный ответ (403 на check-in — устройство не найдено)" \
    '[[ "$(resp_explain "PUT /mdm/checkin" 403 "Отсутствует устройство с udid x")" == "известный ответ Ringo: устройство"* ]]'
  check "resp_explain: общее правило * 401" '[[ "$(resp_explain "GET /api/v1/x" 401 "Ошибка авторизации")" == *авторизация* ]]'
  check "resp_explain: из схемы 3.x (200 на check-in)" '[[ "$(resp_explain "PUT /mdm/checkin" 200 "")" == "описан в схеме API: MDM check-in"* ]]'
  check "resp_explain: неизвестный код — пусто" '[[ -z "$(resp_explain "PUT /mdm/checkin" 418 "")" ]]'
  # снимки схем: выбор, совпадение, сохранение новой (во временной папке)
  SCHEMA_DIR="$(mktemp -d)"; cp "$FIX"/schemas/*.json "$SCHEMA_DIR/"
  cp "$FIX/schemas/swagger_2.4.4.json" "$SCHEMA_DIR/swagger_2.x_20260101_deadbeef.json"
  check "schema_match: точная версия важнее авто-снимка" '[[ "$(basename "$(schema_match <<<"$OPS2")")" == swagger_2.4.4.json ]]'
  check "schema_match: новой схемы среди снимков нет" '[[ -z "$(schema_match <<<"$OPS3"$'"'"'\nGET /new/route'"'"')" ]]'
  SAVE_SCHEMA=1; HN=mdm.example.com; RINGO_FAM=3; RINGO_VER=""
  save_schema "$FIX/schemas/swagger_3.x.json"
  check "save_schema: без версии — swagger_3.x_<дата>_<хеш>.json" '[[ "$(basename "$SCHEMA_SAVED")" =~ ^swagger_3\.x_[0-9]{8}_[0-9a-f]{8}\.json$ ]]'
  RINGO_VER=3.2.0; save_schema "$FIX/schemas/swagger_3.x.json"
  check "save_schema: снимок с подтверждённой версией" '[[ "$(basename "$SCHEMA_SAVED")" == swagger_3.2.0.json ]]'
  HN=components; save_schema "$FIX/schemas/swagger_3.x.json"
  check "save_schema: схему с именем сервера внутри не сохраняет" '[[ -z "$SCHEMA_SAVED" && "$SCHEMA_NOTE" == *"имя сервера"* ]]'
  rm -rf "$SCHEMA_DIR"
  exit "$FAILS"
); r=$?; FAILS=$((FAILS + r))

echo "▸ Ringo 3.2: версия и HTTP-вердикты без сети"
(
  . "$ROOT/lib/util.sh"
  . "$ROOT/modules/ringo/lib/http.sh"
  . "$ROOT/modules/ringo/lib/api.sh"
  . "$ROOT/modules/ringo/lib/endpoints.sh"
  . "$ROOT/modules/ringo/lib/net.sh"
  FPD="$(mktemp -d)"; trap 'rm -rf "$FPD"' EXIT
  TMP="$FPD/body"; SCHEMA_DIR="$FPD"; CHECK_SCEP_PROXY=0; SAVE_SCHEMA=0
  HOST=https://example.invalid; API_TOKEN=test-credential; SWAGGER_FILE=""
  VERSION_CODE=200; SWAGGER_CODE=401
  # Эмулятор проверяет HTTPS, передачу заголовка через stdin и отсутствие токена в argv.
  curl() {
    local output="" arg last="" request_header flags=" $* "
    while (( $# )); do
      arg=$1; shift
      if [[ "$arg" == -o ]]; then output=$1; shift; fi
      last=$arg
    done
    case "$last" in
      */api/v1/version)
        [[ "$flags" != *" -k "* && "$flags" != *test-credential* && "$flags" == *" --proto =https "* ]] || return 1
        IFS= read -r request_header
        [[ "$request_header" == 'header = "X-Auth-Token: test-credential"' ]] || return 1
        printf '{"version":"3.2"}' >"$output"
        printf '%s' "$VERSION_CODE" ;;
      */api/v1/documentation-json)
        cp "$SCHEMA_DIR/swagger_3.2.json" "$output"
        printf '%s' "$SWAGGER_CODE" ;;
      *) return 1 ;;
    esac
  }
  printf '{"openapi":"3.0.0","info":{"version":"1.0.0"},"paths":{"/agent/checkin":{"put":{}},"/api/v1/self-service/branding":{"get":{}}}}' >"$SCHEMA_DIR/swagger_3.2.json"
  detect_ringo
  check "закрытый Swagger: версия подтверждена токеном, снимок выбран точно" \
    '[[ "$RINGO_VER" == 3.2 && "$API_SRC" == "локальная swagger_3.2.json" ]] && api_has "GET /api/v1/self-service/branding"'
  VERSION_CODE=401; SWAGGER_CODE=200; detect_ringo
  check "совпадение операций Swagger не выдаётся за версию продукта" \
    '[[ -z "$RINGO_VER" && "$VERSION_NOTE" == *401* && "$RINGO_FAM" == 3 && "$API_SAME" == *3.2* ]]'
  HOST=http://example.invalid; detect_ringo
  check "токен не отправляется по HTTP" '[[ -z "$RINGO_VER" && "$VERSION_NOTE" == *HTTPS* ]]'

  endpoints_init
  check "разрешённый список содержит только GET, включая health и новый Self Service" \
    'printf "%s\n" "${ENDPOINTS[@]}" | awk -F"|" '\''$1 != "GET" {exit 1} $2 == "/health" {health=1} $2 == "/api/v1/self-service/branding" {branding=1} END{if (!health || !branding) exit 1}'\'''
  path=/agent/manifest; public=1; INTERNAL=1; stub="-"; size=10
  code=302; endpoint_verdict
  check "HTTP 302 — перенаправление" '[[ "$status" == INFO && "$verdict" == *перенаправление* ]]'
  code=400; endpoint_verdict
  check "HTTP 400 неизвестного происхождения — предупреждение" '[[ "$status" == WARN ]]'
  code=401; endpoint_verdict
  check "HTTP 401 на открытом маршруте пакета — предупреждение" '[[ "$status" == WARN ]]'
  path=/api/v1/self-service/branding; stub=app; endpoint_verdict
  check "HTTP 401 от приложения на защищённом эндпоинте — требуется авторизация" '[[ "$status" == INFO && "$verdict" == *авторизации* ]]'
  path=/health; code=200; stub="-"
  printf '{"status":"ok","details":{"db":{"status":"up"}}}' >"$TMP"
  endpoint_verdict
  check "health подтверждает ответ backend и PostgreSQL" '[[ "$status" == OK ]]'
  printf '{"status":"error","details":{"db":{"status":"down"}}}' >"$TMP"
  endpoint_verdict
  check "HTTP 200 с недоступной БД — FAIL" '[[ "$status" == FAIL ]]'
  : >"$TMP"; endpoint_verdict
  check "пустой HTTP 200 в health — FAIL" '[[ "$status" == FAIL ]]'
  printf '<html>"statusCode":400</html>' >"$TMP"
  check "упоминание statusCode в HTML не подтверждает ответ приложения" '! app_status 400'
  exit "$FAILS"
); r=$?; FAILS=$((FAILS + r))

echo "▸ WAF: признаки блокировки и контрольное правило без сети"
(
  . "$ROOT/lib/util.sh"
  . "$ROOT/modules/ringo/lib/endpoints.sh"
  . "$ROOT/modules/ringo/lib/http.sh"
  . "$ROOT/modules/ringo/lib/waf.sh"
  OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
  HOST=https://example.invalid; TMP="$OUT/body"; BLOCK_RE='request rejected'
  curl() {
    local output="" arg marked=0
    while (( $# )); do
      arg=$1; shift
      if [[ "$arg" == -o ]]; then output=$1; shift; fi
      if [[ "$arg" == "$WAF_CANARY_HEADER" ]]; then marked=1; fi
    done
    if (( marked )); then
      printf 'Request rejected. Support ID: CONTROL-01\n' >"$output"
      printf '< HTTP/1.1 403 Forbidden\n< X-Ringo-Audit-Canary: blocked\n' >&2
      printf '403 40 0.1 0.01 0.02 0.05'
    else
      printf 'Enrollment page\n' >"$output"
      printf '< HTTP/1.1 200 OK\n' >&2
      printf '200 16 0.1 0.01 0.02 0.05'
    fi
  }
  read -r baseline _ _ _ <<<"$(probe /enroll)"
  baseline_marker=0; waf_canary_marker && baseline_marker=1
  read -r control _ _ stub <<<"$(probe /enroll waf-canary)"
  control_marker=0; waf_canary_marker && control_marker=1
  waf_canary_result "$baseline" "$baseline_marker" "$control" "$control_marker"
  check "HTTP 403 и маркер подтверждают контрольное правило" \
    '[[ "$WAF_STATUS" == OK && "$stub" == waf-block ]]'
  waf_canary_result 200 0 403 0
  check "HTTP 403 без маркера не подтверждает правило" '[[ "$WAF_STATUS" == WARN ]]'
  waf_canary_result 200 0 200 0
  check "обычный успешный ответ без блокировки не подтверждает правило" '[[ "$WAF_STATUS" == WARN ]]'
  waf_canary_result 403 0 403 1
  check "базовая блокировка делает сравнение неинформативным" '[[ "$WAF_STATUS" == INFO ]]'
  printf '< HTTP/1.1 100 Continue\n< X-Ringo-Audit-Canary: blocked\n< HTTP/2 403\n' >"$TMP.v"
  check "маркер считается только в конечном HTTP-ответе" '! waf_canary_marker'
  path=/enroll; public=1; INTERNAL=1; code=413; stub=waf-block
  endpoint_verdict
  check "HTTP 413 со страницей WAF оставляет подсказку о журнале" \
    '[[ "$status" == WARN && "$verdict" == *WAF* && "$verdict" == *413* ]]'
  exit "$FAILS"
); r=$?; FAILS=$((FAILS + r))

echo "▸ отчёт: новый формат и чтение старых результатов"
(
  . "$ROOT/lib/util.sh"
  OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
  write_metadata "$OUT/run.json" RUN_DATE '8 декабря 2026' RUN_DUR 18 UNKNOWN ignored
  load_metadata "$OUT/run" RUN_DATE RUN_DUR
  check "метаданные JSON сохраняют UTF-8 и числовые поля" '[[ "$RUN_DATE" == "8 декабря 2026" && "$RUN_DUR" == 18 && -z "${UNKNOWN:-}" ]]'
  printf '%s\n' 'RUN_DATE=2026-12-08\ 11:10:22' 'RUN_DUR=17' 'OUTSIDE=не\ для\ отчёта' >"$OUT/legacy.txt"
  check "старый формат читается как значения по списку полей" \
    '[[ "$(read_metadata "$OUT/legacy" RUN_DATE RUN_DUR)" == $'\''RUN_DATE=2026-12-08 11:10:22\nRUN_DUR=17'\'' ]]'
  printf '%s\n' 'RUN_DUR=not-a-number' >"$OUT/invalid.txt"
  check "некорректное числовое поле игнорируется" '[[ -z "$(read_metadata "$OUT/invalid" RUN_DUR)" ]]'
  cp "$FIX/ringo_sample.txt" "$OUT/ringo.txt"
  printf 'Ringo MDM: эндпоинты|/some/old/path/ringo.txt|1|0 0 0 0|\n' >"$OUT/results.txt"
  bash "$ROOT/audit.sh" --rebuild "$OUT" --no-open >/dev/null
  check "пересборка отчёта после переноса папки" '[[ -s "$OUT/report.html" ]] && grep -q "8 декабря 2026" "$OUT/report.html"'
  ln -s "$OUT/ringo.txt" "$OUT/link.txt"
  check "папка с симлинком отклоняется" '! report_dir_safe "$OUT"'
  exit "$FAILS"
); r=$?; FAILS=$((FAILS + r))

echo "▸ режим полного прогона и выдержка WebSocket без сети"
(
  OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
  mkdir -p "$OUT/modules/ringo" "$OUT/modules/apple" "$OUT/modules/monitor"
  cp "$ROOT/audit.sh" "$OUT/audit.sh"
  ln -s "$ROOT/lib" "$OUT/lib"; ln -s "$ROOT/report" "$OUT/report"
  printf '#!/usr/bin/env bash\nprintf "Аргумент: %%s\\n" "$@"\n' >"$OUT/modules/ringo/run.sh"
  printf '#!/usr/bin/env bash\nexit 0\n' >"$OUT/modules/apple/run.sh"
  printf 'DO_MON=0\n' >"$OUT/modules/monitor/monitor.sh"
  bash "$OUT/audit.sh" --full https://example.invalid --no-waf-probe --report "$OUT/run/report.html" --no-open >/dev/null
  check "полный прогон без флага DPI пропускает активную проверку пути" \
    'grep -q "Аргумент: --ws-hold" "$OUT/run/ringo.txt" && ! grep -q -- "--dpi" "$OUT/run/ringo.txt"'
  check "полный прогон по умолчанию не включает контрольное правило" \
    '! grep -q -- "--waf-check" "$OUT/run/ringo.txt"'
  bash "$OUT/audit.sh" --ringo https://example.invalid --waf-check --report "$OUT/waf/report.html" --no-open >/dev/null
  check "явная проверка WAF передаётся модулю" 'grep -q -- "--waf-check" "$OUT/waf/ringo.txt"'
  bash "$OUT/audit.sh" --full https://example.invalid --no-waf-probe --waf-check \
    --report "$OUT/no-waf/report.html" --no-open >/dev/null
  check "отключение WAF-проверки имеет приоритет над явным флагом и полным прогоном" \
    '! grep -q -- "--waf-check" "$OUT/no-waf/ringo.txt"'
  before="$(cat "$OUT/run/results.txt")"
  bash "$OUT/audit.sh" --rebuild "$OUT/run" --ringo https://example.invalid --no-open >/dev/null
  check "пересборка не запускает сетевые модули даже при переданном --ringo" \
    '[[ "$(cat "$OUT/run/results.txt")" == "$before" ]]'
  WS_LOG="$OUT/ws.txt"
  printf '%s\n' 'start 1' 'open 1 32 25 20' 'ns 1 error' 'end 1 close:1000 45 1' \
    'start 2' 'open 2 32 25 20' 'ns 2 error' 'end 2 close:1000 45 1' \
    'start 3' 'open 3 32 25 20' 'end 3 done 30 1' >"$WS_LOG"
  . "$ROOT/lib/ui.sh"; . "$ROOT/lib/detail.sh"
  WS_PID=2147483647; WS_HOLD=120; DET=""
  result="$(. "$ROOT/modules/ringo/checks/75_ws_hold/10_result.sh")"
  check "несколько сессий отражаются раздельно, суммарная длительность не даёт OK" \
    '[[ "$result" == *INFO*"45 с за 120 с"* && "$result" != *"[ OK ]"* ]]'
  exit "$FAILS"
); r=$?; FAILS=$((FAILS + r))

echo "▸ lib/detail.sh + отчёт: подробности проверки"
(
  OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
  . "$ROOT/lib/ui.sh"; . "$ROOT/lib/util.sh"; . "$ROOT/lib/detail.sh"; . "$ROOT/report/build.sh"
  TTY_OUT=0; detail_init "$OUT" ringo
  printf '{"message":"Cannot PUT /x"}' >"$OUT/body.json"
  det_new "PUT /x — <проба>"; det_kv "Что проверяется" "маршрут"; det_sec "Запрос"
  det_cmd curl -sk -H "Content-Type: application/json" "https://h/x?a=1&b=2"
  det_text "HTTP/2 404" "server: nginx"; det_sec "Тело ответа"; det_file "$OUT/body.json"
  { echo; echo "T"; hr; echo " Хост: h"; hr; echo " ▸ Раздел"; printf '   [WARN] PUT  /x  404  42B  10ms  маршрута нет\n'; det_ref; } >"$OUT/ringo.txt"
  html=$(render_module "$OUT/ringo.txt" m1)
  grep -q '↳ подробнее: details/ringo/001.txt' "$OUT/ringo.txt" &&
  grep -q "^\$ curl -sk -H 'Content-Type: application/json' 'https://h/x?a=1&b=2'$" "$OUT/details/ringo/001.txt" &&
  grep -q '<template class="det" data-title="PUT /x — &lt;проба&gt;">' <<<"$html" &&
  grep -q '<div class="dcmd"><code>curl' <<<"$html" &&
  grep -q '<span class="hk">server</span>: nginx' <<<"$html" &&
  grep -q '<dt>Что проверяется</dt><dd>маршрут</dd>' <<<"$html" &&
  ! grep -q 'class="note">подробнее' <<<"$html"
) && ok "файл подробностей, экранирование команды, <template> в строке отчёта" || bad "подробности проверки"

echo "▸ report/build.sh (отчёт из фикстуры)"
(
  OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
  . "$ROOT/lib/ui.sh"; . "$ROOT/lib/util.sh"; . "$ROOT/report/build.sh"
  LOGDIR="$OUT"; REPORT="$OUT/report.html"; RUN_DATE=now; RUN_T0=$SECONDS; RINGO_URL=https://mdm.example.com
  DO_MON=0; ORIG_ARGS=""
  RESULTS=("Ringo MDM: эндпоинты|$FIX/ringo_sample.txt|1|33 3 4 0|")
  build_report >/dev/null
  rows=$(grep -o 'class="row ' "$REPORT" | wc -l | tr -d ' ')
  lines=$(grep -cE '^ *\[( OK |INFO|WARN|FAIL)\]' "$FIX/ringo_sample.txt")
  [[ -s "$REPORT" && "$rows" == "$lines" ]] && grep -q '</html>' "$REPORT" && grep -q -- '--accent' "$REPORT"
) && ok "каждая строка проверки → строка отчёта, стили встроены" || bad "build_report"

echo "▸ report/diff.sh (сравнение двух запусков из фикстуры)"
(
  OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
  . "$ROOT/lib/ui.sh"; . "$ROOT/lib/util.sh"; . "$ROOT/report/build.sh"; . "$ROOT/report/diff.sh"
  mkdir -p "$OUT/a" "$OUT/b"
  cp "$FIX/ringo_sample.txt" "$OUT/a/ringo.txt"
  # B: одна проверка стала FAIL, IP в названии раздела другой — раздел всё равно тот же
  perl -pe '$d ||= s/\[ OK \] GET  \/scep/[FAIL] GET  \/scep/; s/^( ▸ Вмешательство на пути.*— )[0-9.]+:443/${1}10.0.0.1:443/' \
    "$FIX/ringo_sample.txt" >"$OUT/b/ringo.txt"
  for x in a b; do printf 'Ringo MDM: эндпоинты|%s|0|0 0 0 0|\n' "$OUT/$x/ringo.txt" >"$OUT/$x/results.txt"; done
  res=$(build_diff "$OUT/a" "$OUT/b" "$OUT/diff.html")
  check "diff_rows: эндпоинт — ключ «МЕТОД путь»" 'diff_rows "$FIX/ringo_sample.txt" | grep -q "|GET /scep?operation=GetCACaps|OK|"'
  check "build_diff: одно различие, ухудшение помечено" '[[ "$res" == *": 1" ]] && grep -q "<tr class=\"worse\">" "$OUT/diff.html" && grep -q "</html>" "$OUT/diff.html"'
  exit "$FAILS"
); r=$?; FAILS=$((FAILS + r))

echo
echo "Пройдено: $PASS, ошибок: $FAILS"
exit $(( FAILS > 0 ))

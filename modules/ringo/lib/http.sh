# shellcheck shell=bash
# HTTP-пробы: probe/probe_retry, разбор ответа приложения, сохранение ответов.
# Подключается через source из modules/ringo/run.sh; сам не запускается.

# ---------- запрос: "<code> <size> <ms> <сигнатура>", тело ответа — в $TMP ----------
WAF_CANARY_HEADER='X-Ringo-Audit-Canary: 1'

probe() { # путь из списка GET-запросов, необязательный режим waf-canary
  local path="$1" mode="${2:-}" out rc code size t tc ta tf stage stub="-" headers=()
  [[ "$mode" == waf-canary ]] && headers=(-H "$WAF_CANARY_HEADER")
  : >"$TMP"
  printf '%s\n' "$HOST$path" >"$TMP.url"
  printf '%s\n' "$mode" >"$TMP.mode"
  out=$(curl -q -s -v -m 10 ${headers[@]+"${headers[@]}"} -o "$TMP" -w '%{http_code} %{size_download} %{time_total} %{time_connect} %{time_appconnect} %{time_starttransfer}' -- "$HOST$path" 2>"$TMP.v"); rc=$?
  read -r code size t tc ta tf <<<"${out:-000 0 0 0 0 0}"
  # время до первого байта — отдельно от загрузки (probe работает в подоболочке, поэтому через файл)
  awk -v x="${tf:-0}" 'BEGIN{printf "%d", x*1000}' >"$TMP.t"
  if [[ "$code" == "000" ]] || (( rc != 0 )); then
    code=000
    # при таймауте curl обнуляет time_connect, поэтому этап берём из -v: «Connected to» — TCP есть,
    # «Server hello» / сертификат — TLS прошёл
    stage=tcp
    grep -q '^\* Connected to' "$TMP.v" 2>/dev/null && stage=tls
    { grep -qiE 'Server hello|Server certificate|SSL connection using' "$TMP.v" 2>/dev/null \
      || awk -v x="$ta" 'BEGIN{exit !(x>0)}'; } && stage=http
    stub="curl-rc$rc:$stage"
  elif [[ "$code" == "200" && "$path" =~ ^/(health|mdm/|api/|agent/) ]] && head -c 200 "$TMP" | grep -qi '<!doctype html\|<html'; then
    stub="spa-html"
  elif [[ "$code" == "503" ]] && grep -qi "No server is available" "$TMP" 2>/dev/null; then
    stub="haproxy-503"
  elif [[ "$code" == "503" && "$size" == "107" ]]; then
    stub="haproxy-503?"
  elif [[ "$code" =~ ^(403|406|413|418|429|451|501|999)$ ]] && grep -Eqi "$BLOCK_RE" "$TMP" 2>/dev/null; then
    stub="waf-block"
  elif [[ "$code" =~ ^[45] ]] && app_status "$code"; then
    stub="app"
  elif grep -qi "<center>nginx" "$TMP" 2>/dev/null; then
    stub="nginx"
  fi
  printf '%s %s %s %s' "$code" "$size" "$(awk -v t="$t" 'BEGIN{printf "%d", t*1000}')" "$stub"
}
# Разбираем полный JSON. HTML с упоминанием statusCode не считается ответом приложения.
app_status() {
  perl -MJSON::PP=decode_json -0777 -e '
    my $code = shift;
    my $value = eval { decode_json(<>) };
    exit !(ref($value) eq "HASH" && ($value->{statusCode} // "") eq $code && exists($value->{message}));
  ' "$1" "$TMP"
}
app_msg() {
  perl -MJSON::PP=decode_json -0777 -ne '
    BEGIN { binmode STDOUT, ":encoding(UTF-8)" }
    my $value = eval { decode_json($_) };
    next unless ref($value) eq "HASH";
    my $msg = $value->{message};
    $msg = $msg->[0] if ref($msg) eq "ARRAY";
    next unless defined($msg) && !ref($msg);
    $msg =~ s/[\x00-\x1f\x7f]/ /g;
    print substr($msg, 0, 140);
  ' "$TMP"
}
# «Cannot PUT /agent/checkin» — у NestJS это «маршрута нет», а не ответ обработчика
route_missing() { [[ "$(app_msg)" =~ ^Cannot\ (GET|PUT|POST|PATCH|DELETE)\  ]]; }
ttfb() { cat "$TMP.t" 2>/dev/null || echo 0; }

# В отчёт идут метаданные ответа. Cookies, Location и сырое тело остаются вне архива.
report_headers() {
  awk '/^< / {
    value = substr($0, 3); sub(/\r$/, "", value); lower = tolower(value)
    if (lower ~ /^http\/[0-9.]+ [0-9][0-9][0-9]/ ||
        lower ~ /^(server|date|content-type|content-length|connection|via|x-request-id|cf-ray|x-ringo-audit-canary): /) print value
  }' "$TMP.v"
}

RESP_N=0
save_resp() {
  [[ -n "$RESP_DIR" ]] || return 0
  local f; ((RESP_N++))
  f="$RESP_DIR/$(printf '%02d' "$RESP_N")_$(printf '%s' "$1" | LC_ALL=C tr -c 'A-Za-z0-9._-' '_' | cut -c1-60).txt"
  {
    printf '# %s → %s\n' "$1" "$2"
    report_headers
    printf '\nРазмер тела: %s Б\n' "$(wc -c <"$TMP" | tr -d ' ')"
  } >"$f"
}

# что обозначает сигнатура ответа — для подробностей
stub_desc() {
  case "$1" in
    app)          echo "JSON с форматом ошибки приложения" ;;
    nginx)        echo "стандартная страница ошибки nginx — ответил прокси, не приложение" ;;
    waf-block)    echo "страница блокировки WAF" ;;
    spa-html)     echo "HTML веб-интерфейса (SPA) вместо ответа API" ;;
    haproxy-503*) echo "заглушка HAProxy: нет живого бэкенда" ;;
    curl-rc*)     echo "ответа нет: $(net_hint $(stub_rc "$1"))" ;;
    -)            echo "обычный ответ — признаков ошибки прокси, WAF или приложения нет" ;;
    *)            echo "не опознана" ;;
  esac
}
det_probe() {
  [[ -n "$DET" ]] || return 0
  local url mode; url=$(cat "$TMP.url"); mode=$(cat "$TMP.mode")
  det_sec "Запрос"
  if [[ "$mode" == waf-canary ]]; then det_cmd curl -q -sS -m 10 -H "$WAF_CANARY_HEADER" "$url"
  else det_cmd curl -q -sS -m 10 "$url"; fi
  det_sec "Ответ"
  report_headers >>"$DET"
  det_kv "Размер тела" "$(wc -c <"$TMP" | tr -d ' ') Б"
  return 0
}
det_probe_verdict() { # сигнатура [первый байт мс] [всего мс]
  [[ -n "$DET" ]] || return 0
  det_sec "Разбор"
  det_kv "Сигнатура ответа" "$1 — $(stub_desc "$1")"
  [[ -n "${2:-}" ]] && det_kv "Время" "первый байт ${2} мс, всего ${3:-?} мс"
  [[ "$1" == app ]] && det_resp_meaning
  return 0
}

# ожидаем ли ответ приложения: по таблице известных ответов и по описанию кода в схеме (вызывать до следующей пробы)
det_resp_meaning() {
  [[ -n "$DET" ]] || return 0
  local url path code e
  url=$(cat "$TMP.url")
  path="${url#"$HOST"}"; path="${path%%\?*}"
  code=$(sed -nE 's/^< HTTP\/[0-9.]+ ([0-9]{3}).*/\1/p' "$TMP.v" 2>/dev/null | tail -1)
  e="$(resp_explain "GET $path" "$code" "$(app_msg)")"
  if [[ -n "$e" ]]; then det_kv "Что значит ответ" "$e"
  else det_kv "Что значит ответ" "код $code для GET $path не описан ни в схеме API, ни в schemas/known_responses.tsv"; fi
  return 0
}

# probe с одним повтором при отсутствии ответа: CODE SIZE MS STUB, FIRST — сигнатура неудачной 1-й попытки
probe_retry() {
  FIRST=""
  read -r CODE SIZE MS STUB <<<"$(probe "$@")"
  if [[ "$CODE" == "000" ]]; then
    FIRST="$STUB"
    read -r CODE SIZE MS STUB <<<"$(probe "$@")"
    [[ "$CODE" == "000" ]] && FIRST=""
  fi
}

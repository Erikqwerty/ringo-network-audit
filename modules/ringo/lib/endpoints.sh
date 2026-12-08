# shellcheck shell=bash
# Разрешённые GET-запросы. Swagger уточняет состав маршрутов, но не расширяет список запросов.

endpoints_init() {
  local gui="Веб-интерфейс и API"
  ENDPOINTS=(
    "GET|/health||Сервер|0|состояние backend и базы данных"
    "GET|/scep?operation=GetCACaps||MDM|1|SCEP: возможности CA"
    "GET|/socket.io/||Агент|1|маршрут Socket.IO"
    "GET|/agent/bundle||Агент|1|пакет агента для macOS"
    "GET|/agent/manifest||Агент|1|манифест агента для macOS"
    "GET|/agent/enroll||Enroll|1|скачивание агента Windows или Linux"
    "GET|/enroll||Enroll|1|страница регистрации"
    "GET|/mdm/enroll||Enroll|1|скачивание MDM-профиля"
    "GET|/api/v1/self-service/agent/status||Self Service|1|статус агента"
    "GET|/api/v1/self-service/branding||Self Service|1|лого клиента Self Service"
  )
  if (( CHECK_SCEP_PROXY )); then
    ENDPOINTS+=("GET|/scep-proxy?operation=GetCACaps||SCEP Proxy|1|прокси к внешнему SCEP")
  fi
  ENDPOINTS+=(
    "GET|/||$gui|0|веб-интерфейс"
    "GET|/api/v1/version||$gui|0|версия продукта"
    "GET|/api/v1/settings/branding||$gui|0|логотипы интерфейса и входа"
    "GET|/api/v1/documentation-json||$gui|0|схема API"
  )
}

optional_endpoint() {
  case "$1" in
    /agent/enroll|/api/v1/self-service/agent/status|/api/v1/self-service/branding|/api/v1/settings/branding) return 0 ;;
    *) return 1 ;;
  esac
}

requires_credentials() {
  case "$1" in
    /agent/enroll|/mdm/enroll|/api/v1/version|/api/v1/self-service/*) return 0 ;;
    *) return 1 ;;
  esac
}

# Проверяем содержимое успешных ответов для маршрутов с известным форматом.
endpoint_body_ok() {
  case "$1" in
    /agent/bundle) [[ "$(head -c 4 "$TMP")" == 'xar!' ]] ;;
    /agent/manifest) grep -aq '<plist' "$TMP" && grep -aq 'software-package' "$TMP" ;;
    /) head -c 4096 "$TMP" | grep -qiE '<!doctype html|<html' ;;
    /health) ringo_health_ok "$TMP" ;;
    /api/v1/*)
      perl -MJSON::PP=decode_json -0777 -e '
        my $route = shift;
        my $body = eval { decode_json(<>) };
        exit 1 unless ref($body) eq "HASH";
        if ($route eq "/api/v1/documentation-json") {
          exit !(ref($body->{paths}) eq "HASH" && ($body->{openapi} || $body->{swagger}));
        }
        if ($route eq "/api/v1/version") {
          exit !(($body->{version} // "") =~ /\A[0-9]+(?:\.[0-9]+)+\z/);
        }
      ' "$1" "$TMP" 2>/dev/null ;;
    *) return 1 ;;
  esac
}

# Читает path, public, code, stub, size и INTERNAL; устанавливает status и verdict.
endpoint_verdict() {
  status=INFO
  if [[ "$stub" == waf-block ]]; then
    status=WARN; verdict="ответ HTTP $code похож на блокировку WAF — проверьте её журнал"
    return 0
  fi
  case "$code" in
    000)
      [[ "$public" == 1 || "$INTERNAL" == 1 ]] && status=FAIL
      verdict="нет ответа: $(net_hint $(stub_rc "$stub"))" ;;
    301|302|303|307|308)
      verdict="перенаправление HTTP $code" ;;
    401|403|444)
      if [[ "$public" == 0 && "$INTERNAL" == 0 ]]; then
        verdict="доступ с этой точки ограничен (HTTP $code)"
      elif [[ "$stub" == app ]] && requires_credentials "$path"; then
        verdict="ответ формата приложения HTTP $code, нужны данные авторизации"
      else
        status=WARN; verdict="доступ ограничен (HTTP $code), проверьте прокси и права"
      fi ;;
    404)
      if optional_endpoint "$path" && [[ -z "$API_OPS" ]]; then
        verdict="HTTP 404 — доступность функции для этой версии не подтверждена"
      elif [[ "$public" == 0 && "$INTERNAL" == 0 ]]; then
        verdict="HTTP 404 — путь недоступен с этой точки"
      else
        status=WARN
        if [[ "$stub" == app ]] && route_missing; then
          verdict="маршрут не найден в приложении"
        elif same_as_nf "$code" "$size"; then
          verdict="HTTP 404 как на несуществующем пути — проверьте маршрут на прокси"
        else verdict="HTTP 404 — проверьте путь и версию Ринго"; fi
      fi ;;
    400)
      if [[ "$path" == /scep-proxy* && "$stub" == app ]] && grep -Eqi 'не включ|not enabled|disabled|выключ' <<<"$(app_msg)"; then
        verdict="SCEP Proxy выключен в настройках"
      elif [[ "$path" == /socket.io/ ]] && grep -aq 'Transport unknown' "$TMP"; then
        verdict="Socket.IO ответил на запрос без параметров транспорта"
      elif [[ "$stub" == app ]] && requires_credentials "$path"; then
        verdict="ответ приложения HTTP 400, для проверки нужен запрос штатного клиента"
      else
        status=WARN; verdict="HTTP 400 — доступность маршрута не подтверждена"
      fi ;;
    500|502|503|504)
      [[ "$public" == 1 || "$INTERNAL" == 1 ]] && status=FAIL
      verdict="HTTP $code — проверьте журналы прокси и backend" ;;
    200)
      case "$path" in
        *operation=GetCACaps)
          if grep -aqE '^(POSTPKIOperation|SHA-256|AES|SCEPStandard|Renewal)([[:space:]]|$)' "$TMP"; then
            status=OK; verdict="SCEP вернул список возможностей"
          else status=WARN; verdict="ответ HTTP 200 без списка возможностей SCEP"; fi ;;
        /health)
          if endpoint_body_ok "$path"; then status=OK; verdict="backend отвечает, PostgreSQL доступен"
          else status=FAIL; verdict="HTTP 200 без статуса ok и db up"; fi ;;
        /api/v1/documentation-json)
          if endpoint_body_ok "$path"; then
            [[ "$INTERNAL" == 0 ]] && status=WARN
            verdict="схема API доступна без авторизации"
          else status=WARN; verdict="HTTP 200 без документа OpenAPI"; fi ;;
        /agent/enroll|/mdm/enroll)
          status=WARN; verdict="HTTP 200 без учётных данных — проверьте, требуется ли авторизация" ;;
        /|/agent/bundle|/agent/manifest|/api/v1/*)
          if endpoint_body_ok "$path"; then
            [[ "$public" == 1 || "$INTERNAL" == 1 ]] && status=OK
            verdict="получен ответ ожидаемого формата"
          else status=WARN; verdict="HTTP 200, формат ответа отличается от ожидаемого"; fi ;;
        *) verdict="HTTP 200 — конфигурацию маршрута проверьте по журналу backend" ;;
      esac ;;
    *)
      [[ "$public" == 1 || "$INTERNAL" == 1 ]] && status=WARN
      verdict="HTTP $code — доступность маршрута не подтверждена" ;;
  esac
}

# shellcheck shell=bash
# Схема API (swagger) и определение версии Ringo.
# Подключается через source из modules/ringo/run.sh; сам не запускается.

# ---------- схема API (swagger) и версия Ringo ----------
# «МЕТОД путь» по строке на операцию. python3 → jq → grep (grep видит только первый метод пути).
swagger_ops() {
  local f="$1" py
  py="$(safe_python)"
  if [[ -n "$py" ]]; then
    "$py" - "$f" 2>/dev/null <<'PY' && return
import json, sys
for p, v in json.load(open(sys.argv[1])).get("paths", {}).items():
    for m in v:
        if m in ("get", "put", "post", "patch", "delete"):
            print(m.upper(), p)
PY
  fi
  if command -v jq >/dev/null 2>&1; then
    jq -r '.paths | to_entries[] | .key as $p | .value | keys[] | select(test("^(get|put|post|patch|delete)$")) | ascii_upcase + " " + $p' "$f" 2>/dev/null && return
  fi
  grep -oE '"/[^"]*" *: *\{ *"(get|put|post|patch|delete)"' "$f" 2>/dev/null \
    | sed -E 's/^"([^"]*)" *: *\{ *"([a-z]+)"/\2 \1/' | awk '{print toupper($1), $2}'
}
# описанные в схеме ответы: «МЕТОД путь<TAB>код<TAB>описание» (в 2.4.4 почти пусто — см. known_responses.tsv)
swagger_responses() {
  local f="$1" py; py="$(safe_python)"
  [[ -f "$f" && -n "$py" ]] || return 0
  "$py" - "$f" 2>/dev/null <<'PY'
import json, sys
for p, v in json.load(open(sys.argv[1])).get("paths", {}).items():
    for m, op in v.items():
        if m in ("get", "put", "post", "patch", "delete"):
            for code, r in (op.get("responses") or {}).items():
                d = " ".join(((r or {}).get("description") or "").split())
                if d: print(f"{m.upper()} {p}\t{code}\t{d}")
PY
}
# что значит ответ приложения: сначала таблица известных ответов (schemas/known_responses.tsv),
# затем описание кода в схеме. Печатает «источник: пояснение» или ничего.
resp_explain() { # «МЕТОД /путь» код message
  local op="$1" code="$2" msg="$3" o c frag mean
  if [[ -f "$SCHEMA_DIR/known_responses.tsv" ]]; then
    while IFS=$'\t' read -r o c frag mean; do
      [[ -z "$o" || "$o" == \#* ]] && continue
      [[ "$o" == "*" || "$o" == "$op" ]] && [[ "$c" == "$code" ]] && [[ -z "$frag" || "$msg" == *"$frag"* ]] || continue
      echo "известный ответ Ringo: $mean"; return 0
    done <"$SCHEMA_DIR/known_responses.tsv"
  fi
  mean=$(awk -F'\t' -v o="$op" -v c="$code" '$1 == o && $2 == c {print $3; exit}' <<<"${API_RESP:-}")
  [[ -n "$mean" ]] && echo "описан в схеме API: $mean"
  return 0
}

API_OPS=""   # операции текущей схемы; пусто — схемы нет, фильтрации нет
API_FILE=""; API_RESP=""
api_has() { [[ -z "$API_OPS" ]] || grep -qFx "$1" <<<"$API_OPS"; }   # "МЕТОД /путь" без query
swagger_label() { # путь к локальной схеме -> версия по имени файла
  local b; b="$(basename "$1" .json)"
  case "$b" in swagger) echo "3.x" ;; swagger_*) echo "${b#swagger_}" ;; *) echo "$b" ;; esac
}
# снимок с точной версией в имени: swagger_3.2.0.json (а не swagger_3.x.json или swagger_3.x_<дата>_<хеш>.json)
is_versioned() { [[ "$(basename "$1")" =~ ^swagger_[0-9]+(\.[0-9]+)+\.json$ ]]; }
ops_hash() { cksum | awk '{printf "%08x", $1}'; }   # stdin: отсортированные операции
# снимок с тем же набором операций, что у схемы сервера (точные версии — в приоритете). stdin: операции
schema_match() {
  local want f hit=""
  want="$(sort -u)"
  for f in "$SCHEMA_DIR"/swagger_*.json; do
    [[ -f "$f" ]] || continue
    [[ "$(swagger_ops "$f" | sort -u)" == "$want" ]] || continue
    if is_versioned "$f"; then echo "$f"; return 0; fi
    [[ -z "$hit" ]] && hit="$f"
  done
  [[ -n "$hit" ]] && echo "$hit"
  return 0
}
# новая схема с сервера -> schemas/: с точной версией — swagger_<версия>.json, без — swagger_<сем>.x_<дата>_<хеш>.json.
# Результат: SCHEMA_SAVED (путь) или SCHEMA_NOTE (почему не сохранена)
save_schema() { # файл схемы
  local src="$1" h name
  SCHEMA_SAVED=""; SCHEMA_NOTE=""
  (( SAVE_SCHEMA )) || { SCHEMA_NOTE="новая, не сохранена (--no-save-schema)"; return 0; }
  # схема генерируется из кода и одинакова для всех установок; имя сервера в ней — признак чужих данных
  if grep -qiF "$HN" "$src" 2>/dev/null; then SCHEMA_NOTE="новая, не сохранена: в ней встречается имя сервера"; return 0; fi
  h="$(swagger_ops "$src" | sort -u | ops_hash)"
  if [[ "$RINGO_VER" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
    name="swagger_$RINGO_VER.json"; [[ -e "$SCHEMA_DIR/$name" ]] && name="swagger_${RINGO_VER}_$h.json"
  else
    name="swagger_${RINGO_FAM:-0}.x_$(date +%Y%m%d)_$h.json"
  fi
  if cp "$src" "$SCHEMA_DIR/$name" 2>/dev/null; then SCHEMA_SAVED="$SCHEMA_DIR/$name"
  else SCHEMA_NOTE="новая, не сохранена: нет записи в $SCHEMA_DIR"; fi
  return 0
}

# Версия продукта подтверждается только авторизованным GET с проверкой TLS.
ringo_version() {
  local code body="$FPD/ringo_version.json"
  [[ -n "$API_TOKEN" ]] || return 0
  if [[ "$HOST" != https://* || ! "$API_TOKEN" =~ ^[A-Za-z0-9._~+/-]+=*$ ]]; then
    VERSION_NOTE="для проверки версии нужны HTTPS и токен Ринго"
    return 0
  fi
  code=$(printf 'header = "X-Auth-Token: %s"\n' "$API_TOKEN" |
    curl -q -s --proto '=https' -m 10 --config - -o "$body" -w '%{http_code}' -- "$HOST/api/v1/version" 2>/dev/null) || {
    VERSION_NOTE="не удалось выполнить HTTPS-запрос версии"
    return 0
  }
  if [[ "$code" != 200 ]]; then
    VERSION_NOTE="запрос версии вернул HTTP $code"
    return 0
  fi
  RINGO_VER=$(perl -MJSON::PP=decode_json -0777 -ne '
    my $value = eval { decode_json($_) };
    print $value->{version} if ref($value) eq "HASH" && ($value->{version} // "") =~ /\A[0-9]+(?:\.[0-9]+)+\z/;
  ' "$body")
  if [[ -n "$RINGO_VER" ]]; then VER_HOW="по /api/v1/version"
  else VERSION_NOTE="в ответе API нет номера версии Ринго"; fi
}

detect_ringo() {
  local code live="$FPD/swagger_live.json" lf match live_ops=""
  RINGO_FAM=""; RINGO_VER=""; VER_HOW=""; VERSION_NOTE=""
  API_OPS=""; API_FILE=""; API_RESP=""; API_SRC="нет"; API_SAME=""
  SCHEMA_SAVED=""; SCHEMA_NOTE=""
  ringo_version

  if [[ -n "$SWAGGER_FILE" ]]; then
    API_OPS="$(swagger_ops "$SWAGGER_FILE")"
    if [[ -n "$API_OPS" ]]; then
      API_SRC="$(basename "$SWAGGER_FILE") (--swagger)"; API_FILE="$SWAGGER_FILE"
    fi
  else
    code=$(curl -q -s -m 20 -o "$live" -w '%{http_code}' -- "$HOST/api/v1/documentation-json" 2>/dev/null)
    [[ "$code" == 200 ]] && live_ops="$(swagger_ops "$live")"
    if [[ -n "$live_ops" ]]; then
      API_OPS="$live_ops"; API_SRC="с сервера"; API_FILE="$live"
    fi
  fi

  if [[ -n "$RINGO_VER" ]]; then RINGO_FAM="${RINGO_VER%%.*}"
  elif [[ -n "$API_OPS" ]] && grep -qFx "PUT /agent/checkin" <<<"$API_OPS"; then
    RINGO_FAM=3; VER_HOW="семейство по операциям API"
  fi

  if [[ -n "$live_ops" ]]; then
    match="$(schema_match <<<"$live_ops")"
    if [[ -n "$match" ]]; then
      API_SAME="набор операций совпадает со снимком $(swagger_label "$match")"
    elif (( SAVE_SCHEMA )); then
      save_schema "$live"
    fi
  fi

  if [[ -z "$API_OPS" && -n "$RINGO_VER" ]]; then
    lf="$SCHEMA_DIR/swagger_$RINGO_VER.json"
    if [[ -f "$lf" ]]; then
      API_OPS="$(swagger_ops "$lf")"
      if [[ -n "$API_OPS" ]]; then API_SRC="локальная $(basename "$lf")"; API_FILE="$lf"; fi
    fi
  fi
  API_RESP="$(swagger_responses "$API_FILE")"
  return 0
}

# shellcheck shell=bash
# Общие утилиты. Подключается через source; сам не запускается. Совместимо с bash 3.2 (macOS).

# Числа — всегда с точкой. В ru_RU awk читает «23.421668» как 23 и печатает «0,0»: ломаются RTT
# из pcap, паузы, тайминги. LC_ALL перекрыл бы LC_NUMERIC, поэтому переносим его в LANG (UTF-8 сохраняется).
if [[ -n "${LC_ALL:-}" ]]; then export LANG="$LC_ALL"; unset LC_ALL; fi
export LC_NUMERIC=C

have() { command -v "$1" >/dev/null 2>&1; }
now_ms() { perl -MTime::HiRes=time -e 'printf "%d", time*1000'; }
host_of() { local h="${1#*://}"; h="${h%%/*}"; echo "${h%%:*}"; }

# таймаут для команд без своего (openssl s_client и т. п.): timeout/gtimeout, иначе perl alarm
TOUT="$(command -v timeout || command -v gtimeout || true)"
with_timeout() { # секунды, команда...
  local s="$1"; shift
  if [[ -n "$TOUT" ]]; then "$TOUT" "$s" "$@"
  else perl -e 'alarm shift; exec @ARGV' "$s" "$@"; fi
}

# python3, который можно звать без побочных эффектов: /usr/bin/python3 без Command Line Tools
# открывает окно установки — такой не годится. Печатает путь или ничего.
safe_python() {
  local py; py="$(command -v python3 || true)"
  [[ "$py" == /usr/bin/python3 ]] && ! xcode-select -p >/dev/null 2>&1 && py=""
  printf '%s' "$py"
}

# сдвиг часов этого компьютера относительно NTP-сервера, в секундах («+1.25» — наши часы отстают).
# python3 (UDP 123 напрямую, до трёх попыток), иначе sntp. Код: 0 — есть ответ, 1 — нет ответа, 9 — нечем проверить.
ntp_offset() { # хост
  local py out; py="$(safe_python)"
  if [[ -n "$py" ]]; then
    out=$("$py" - "$1" <<'PY' 2>/dev/null
import socket, struct, sys, time
# UDP теряется: разовая потеря — ещё не «NTP закрыт», поэтому три попытки
for _ in range(3):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        t0 = time.time(); s.sendto(b'\x1b' + 47 * b'\0', (sys.argv[1], 123)); d, _ = s.recvfrom(512); t1 = time.time()
        w = struct.unpack('!12I', d[:48])
        print("%+.2f" % (w[10] - 2208988800 + w[11] / 2**32 - (t0 + t1) / 2)); sys.exit(0)
    except (OSError, struct.error):
        pass
sys.exit(1)
PY
) || return 1
  elif have sntp; then
    out=$(with_timeout 6 sntp -t 3 "$1" 2>/dev/null | awk 'NR==1 && $1 ~ /^[+-]?[0-9.]+$/ {print $1}')
    [[ -n "$out" ]] || return 1
  else return 9; fi
  printf '%s' "$out"
}

# Состояние Ringo подтверждают оба поля в ответе /health.
ringo_health_ok() {
  perl -MJSON::PP=decode_json -0777 -e '
    my $body = eval { decode_json(<>) };
    exit !(ref($body) eq "HASH" && ($body->{status} // "") eq "ok" && ($body->{details}{db}{status} // "") eq "up");
  ' "$1" 2>/dev/null
}

# Метаданные отчёта хранятся как JSON. Старый формат с %q читается как текст.
write_metadata() {
  local file="$1"; shift
  perl -MJSON::PP=encode_json -MEncode=decode_utf8 -e '
    my %values;
    while (@ARGV) { my ($key, $value) = splice(@ARGV, 0, 2); $values{$key} = decode_utf8($value); }
    print encode_json(\%values), "\n";
  ' -- "$@" >"$file"
}

read_metadata() {
  local base="$1" file; shift
  if [[ -f "$base.json" ]]; then file="$base.json"
  elif [[ -f "$base.txt" ]]; then file="$base.txt"
  else return 1; fi
  [[ ! -L "$file" ]] || return 1
  perl -MJSON::PP=decode_json -e '
    my ($file, @keys) = @ARGV;
    open my $fh, "<", $file or exit 1;
    my %values;
    if ($file =~ /\.json\z/) {
      local $/;
      my $parsed = eval { decode_json(<$fh>) };
      exit 1 unless ref($parsed) eq "HASH";
      %values = %$parsed;
      binmode STDOUT, ":encoding(UTF-8)";
    } else {
      while (<$fh>) {
        chomp;
        next unless /\A([A-Z_]+)=(.*)\z/;
        my ($key, $value) = ($1, $2);
        if ($value eq chr(39).chr(39)) { $value = ""; }
        else { $value =~ s/\\(.)/$1/g; }
        $values{$key} = $value;
      }
    }
    for my $key (@keys) {
      next unless exists $values{$key} && defined($values{$key}) && !ref($values{$key});
      my $value = $values{$key};
      if ($key =~ /\A(?:RUN_DUR|MON_ROUNDS|M_TIMEOUT)\z/) {
        next unless $value =~ /\A[0-9]{1,9}\z/;
        $value = 0 + $value;
      } elsif ($key eq "M_INTERVAL") {
        next unless $value =~ /\A[0-9]{1,9}(?:\.[0-9]{1,5})?\z/;
      }
      $value =~ s/[\x00-\x1f\x7f]/ /g;
      print "$key=$value\n";
    }
  ' "$file" "$@"
}

load_metadata() {
  local values key value
  values=$(read_metadata "$@") || return 1
  while IFS='=' read -r key value; do
    [[ -z "$key" ]] || printf -v "$key" '%s' "$value"
  done <<<"$values"
}

report_dir_safe() {
  [[ -d "$1" ]] || return 1
  local unsafe
  unsafe=$(find -P "$1" ! -type d ! -type f -print -quit) || return 1
  [[ -z "$unsafe" ]]
}

report_log_path() {
  local file="$1/${2##*/}"
  [[ -f "$file" && ! -L "$file" ]] && printf '%s\n' "$file"
}

# shellcheck shell=bash
# Контрольный ответ на несуществующий путь для сравнения с ответами прокси.

endpoints_init
read -r NF_CODE NF_SIZE _ _ <<<"$(probe "/__ringo_nf_$RANDOM$RANDOM")"
same_as_nf() { [[ "$NF_CODE" != 000 && "$1" == "$NF_CODE" && "$2" == "$NF_SIZE" ]]; }

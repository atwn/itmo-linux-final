#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib/common.sh"
require_commands jq python3 iptables ss

watch_file="$LOG_DIR/logwatch.json"
audit_file="$LOG_DIR/secaudit.json"
state_file="$LOG_DIR/blocked-ips.tsv"
protected_file="$ROOT_DIR/conf/protected-ips.local"
dry_run=false
unblock_all=false

while (($#)); do
    case "$1" in
        --logwatch) (($# >= 2)) || error_exit 'Укажите файл после --logwatch'; watch_file=$2; shift 2 ;;
        --secaudit) (($# >= 2)) || error_exit 'Укажите файл после --secaudit'; audit_file=$2; shift 2 ;;
        --dry-run) dry_run=true; shift ;;
        --unblock-all) unblock_all=true; shift ;;
        *) error_exit "Неизвестный аргумент: $1" ;;
    esac
done

if $dry_run && $unblock_all; then
    error_exit 'Выберите только один режим: --dry-run или --unblock-all'
fi

log_action() {
    if $dry_run; then
        printf 'DRY RUN | %s | %s\n' "$1" "$2"
    else
        printf '%s | %s | %s\n' "$(date '+%F %T')" "$1" "$2" | tee -a "$LOG_DIR/actions.log"
    fi
}

rule_args() {
    RULE_ARGS=(-s "$1" -m comment --comment admintool-block -j DROP)
}

valid_ipv4() {
    local address=$1
    [[ $address =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$address" 2>/dev/null
}

require_root() {
    (( EUID == 0 )) || error_exit 'Для изменения iptables запустите respond.sh через sudo'
}

if $unblock_all; then
    require_root
    if [[ ! -f $state_file ]]; then
        printf 'Добавленных admintool блокировок нет\n'
        exit 0
    fi
    while IFS=$'\t' read -r ip added_at; do
        valid_ipv4 "$ip" || continue
        rule_args "$ip"
        if iptables -C INPUT "${RULE_ARGS[@]}" >/dev/null 2>&1; then
            iptables -D INPUT "${RULE_ARGS[@]}" || error_exit "Не удалось снять блокировку $ip"
            log_action INFO "UNBLOCK ip=$ip; added_at=$added_at"
        fi
    done < "$state_file"
    : > "$state_file"
    exit 0
fi

[[ -r $watch_file ]] || error_exit "Не читается файл: $watch_file"
[[ -r $audit_file ]] || error_exit "Не читается файл: $audit_file"
jq -e . "$watch_file" >/dev/null || error_exit "Неверный JSON: $watch_file"
jq -e . "$audit_file" >/dev/null || error_exit "Неверный JSON: $audit_file"
limit=$(read_threshold failed_logins)

protected_ips=()
if [[ -r $protected_file ]]; then
    while IFS= read -r address; do
        [[ -z $address || $address == \#* ]] || protected_ips+=("$address")
    done < "$protected_file"
fi
if [[ -n ${SSH_CONNECTION:-} ]]; then
    protected_ips+=("${SSH_CONNECTION%% *}")
fi
while read -r recv send local_addr peer_addr rest; do
    [[ -n $peer_addr ]] && protected_ips+=("${peer_addr%:*}")
done < <(ss -Htn state established '( sport = :22 )')

is_protected() {
    local address=$1 protected
    for protected in "${protected_ips[@]}"; do
        [[ $address == "$protected" ]] && return 0
    done
    return 1
}

while IFS=$'\t' read -r ip count; do
    [[ -n $ip ]] || continue
    if ! valid_ipv4 "$ip"; then
        log_action WARN "Пропущен неверный IPv4: $ip"
        continue
    fi
    [[ $count =~ ^[0-9]+$ ]] || error_exit "Неверный счётчик для $ip"
    (( count > limit )) || continue
    if is_protected "$ip"; then
        log_action WARN "Пропущен административный IP: $ip"
        continue
    fi
    ((${#protected_ips[@]})) || error_exit 'Не определён защищённый адрес администратора'
    if $dry_run; then
        printf 'DRY RUN: блокировка %s (%s > %s)\n' "$ip" "$count" "$limit"
        continue
    fi
    require_root
    rule_args "$ip"
    if iptables -C INPUT "${RULE_ARGS[@]}" >/dev/null 2>&1; then
        printf 'Правило уже есть: %s\n' "$ip"
        continue
    fi
    iptables -I INPUT 1 "${RULE_ARGS[@]}" || error_exit "Не удалось блокировать $ip"
    printf '%s\t%s\n' "$ip" "$(date '+%F %T')" >> "$state_file"
    chmod 600 "$state_file"
    log_action INFO "BLOCK ip=$ip; failed_logins=$count; limit=$limit"
done < <(jq -r '.top_failed_ips[]? | [.ip, .count] | @tsv' "$watch_file")

unexpected=$(jq -r '.ports.unexpected_ports | length' "$audit_file")
if (( unexpected > 0 )); then
    log_action WARN "Нестандартные слушающие сокеты: $unexpected; проверьте назначение служб"
    printf 'Рекомендация: изучите порты в %s; автоблокировка портов не выполняется\n' "$audit_file"
fi

shopt -s nullglob
health_files=("$LOG_DIR"/health_*.log)
shopt -u nullglob
if ((${#health_files[@]})); then
    latest_health=$(ls -t "${health_files[@]}" | head -n 1)
    if tail -n 1 "$latest_health" | grep -q 'cpu=CRIT('; then
        if $dry_run; then
            printf 'DRY RUN: CPU CRIT — сохранить топ-5 процессов\n'
        else
            python3 "$ROOT_DIR/py/report.py" --top-processes --out "$LOG_DIR/top-processes.json" || error_exit 'Не удалось записать топ процессов'
            log_action INFO 'CPU CRIT: сохранён топ-5 процессов'
        fi
    fi
fi

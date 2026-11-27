#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib/common.sh"
require_commands jq ping df free awk

CPU_LIMIT=$(read_threshold cpu)
MEM_LIMIT=$(read_threshold mem)
DISK_LIMIT=$(read_threshold disk)
LOSS_LIMIT=$(read_threshold loss)

check_cpu() {
    local total1 idle1 total2 idle2 delta_total delta_idle
    read -r total1 idle1 < <(awk '/^cpu / {total=0; for (i=2; i<=9; i++) total+=$i; print total, $5+$6; exit}' /proc/stat)
    sleep 1
    read -r total2 idle2 < <(awk '/^cpu / {total=0; for (i=2; i<=9; i++) total+=$i; print total, $5+$6; exit}' /proc/stat)
    delta_total=$((total2 - total1))
    delta_idle=$((idle2 - idle1))
    (( delta_total > 0 )) || error_exit 'Не удалось измерить загрузку CPU'
    CPU_VALUE=$(( (delta_total - delta_idle) * 100 / delta_total ))
    CPU_LOAD=$(awk '{print $1}' /proc/loadavg)
    CPU_STATUS=$(severity_for "$CPU_VALUE" "$CPU_LIMIT")
    status_code "$CPU_STATUS"
}

check_mem() {
    local total used free_mb shared cache available columns
    read -r total used free_mb shared cache available < <(free -m | awk '$1 == "Mem:" {for (i=2; i<=NF; i++) printf "%s%s", $i, (i<NF ? " " : "\n"); exit}')
    [[ "$total" =~ ^[0-9]+$ && "$available" =~ ^[0-9]+$ ]] || error_exit 'Не распознаны столбцы free -m'
    (( total > 0 )) || error_exit 'Общий объём памяти равен нулю'
    # В версии free на RED OS used уже исключает доступный кэш; повторно его не вычитаем.
    MEM_VALUE=$(( (total - available) * 100 / total ))
    MEM_STATUS=$(severity_for "$MEM_VALUE" "$MEM_LIMIT")
    status_code "$MEM_STATUS"
}

check_disk() {
    local mount value
    DISK_VALUE=0
    DISK_DETAILS=''
    for mount in / /var /home; do
        value=$(df -P "$mount" | awk 'NR==2 {gsub(/%/, "", $5); print $5}')
        [[ "$value" =~ ^[0-9]+$ ]] || error_exit "Не распознан вывод df -P для $mount"
        (( value > DISK_VALUE )) && DISK_VALUE=$value
        DISK_DETAILS+="${mount}:${value}% "
    done
    DISK_STATUS=$(severity_for "$DISK_VALUE" "$DISK_LIMIT")
    status_code "$DISK_STATUS"
}

check_net() {
    local result
    if result=$(LC_ALL=C ping -c 5 -W 2 8.8.8.8); then
        :
    else
        : # Потеря пакетов — результат проверки, а не ошибка сценария.
    fi
    LOSS_VALUE=$(printf '%s\n' "$result" | awk -F, '/packet loss/ {for (i=1; i<=NF; i++) if ($i ~ /packet loss/) {gsub(/[^0-9]/, "", $i); print $i; exit}}')
    [[ "$LOSS_VALUE" =~ ^[0-9]+$ ]] || error_exit 'Не распознан процент потери пакетов ping'
    NET_STATUS=$(severity_for "$LOSS_VALUE" "$LOSS_LIMIT")
    status_code "$NET_STATUS"
}

check_cpu || result=$?
check_mem || result=$?
check_disk || result=$?
check_net || result=$?

timestamp=$(date '+%F %T')
health_file="$LOG_DIR/health_$(date '+%F_%H-%M').log"
line="$timestamp | cpu=$CPU_STATUS($CPU_VALUE%; load=$CPU_LOAD) | mem=$MEM_STATUS($MEM_VALUE%) | disk=$DISK_STATUS($DISK_VALUE%; $DISK_DETAILS) | net=$NET_STATUS($LOSS_VALUE%)"
printf '%s\n' "$line" | tee -a "$health_file"

if [[ $CPU_STATUS == CRIT || $MEM_STATUS == CRIT || $DISK_STATUS == CRIT || $NET_STATUS == CRIT ]]; then
    exit 2
elif [[ $CPU_STATUS == WARN || $MEM_STATUS == WARN || $DISK_STATUS == WARN || $NET_STATUS == WARN ]]; then
    exit 1
fi
exit 0

#!/usr/bin/env bash

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
LOG_DIR="$ROOT_DIR/logs"
CONF_FILE="$ROOT_DIR/conf/thresholds.json"

mkdir -p "$LOG_DIR"

error_exit() {
    local message=$1
    printf '%s | ERROR | %s\n' "$(date '+%F %T')" "$message" | tee -a "$LOG_DIR/admintool.err" >&2
    exit 3
}

require_commands() {
    local command_name
    for command_name in "$@"; do
        command -v "$command_name" >/dev/null || error_exit "Не найдена команда: $command_name"
    done
}

read_threshold() {
    local key=$1 value
    [[ -r "$CONF_FILE" ]] || error_exit "Не читается конфигурация: $CONF_FILE"
    value=$(jq -er --arg key "$key" '.[$key] | select(type == "number" and . == floor and . >= 0 and . <= 100)' "$CONF_FILE") || error_exit "Неверный порог: $key"
    printf '%s\n' "$value"
}

severity_for() {
    local value=$1 threshold=$2
    if (( value >= threshold )); then
        printf 'CRIT\n'
    elif (( value * 10 >= threshold * 8 )); then
        printf 'WARN\n'
    else
        printf 'OK\n'
    fi
}

status_code() {
    case "$1" in
        OK) return 0 ;;
        WARN) return 1 ;;
        CRIT) return 2 ;;
    esac
    error_exit "Неизвестный статус: $1"
}

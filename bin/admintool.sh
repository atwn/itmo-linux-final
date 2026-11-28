#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib/common.sh"

health=false
logs=false
audit=false
respond=false
report=false
all=false
format=html
format_given=false

usage() {
    cat <<'EOF'
Использование: bash bin/admintool.sh [--health] [--logs] [--audit]
               [--respond] [--report] [--format html|json] [--all]
EOF
}

if (($# == 0)); then
    usage
    exit 3
fi

while (($#)); do
    case "$1" in
        --health) health=true; shift ;;
        --logs) logs=true; shift ;;
        --audit) audit=true; shift ;;
        --respond) respond=true; shift ;;
        --report) report=true; shift ;;
        --all) all=true; shift ;;
        --format)
            (($# >= 2)) || error_exit 'Укажите html или json после --format'
            format=$2
            format_given=true
            shift 2
            ;;
        --help) usage; exit 0 ;;
        *) error_exit "Неизвестный аргумент: $1" ;;
    esac
done

[[ $format == html || $format == json ]] || error_exit "Неизвестный формат: $format"
if $all; then
    health=true
    logs=true
    audit=true
    respond=true
    report=true
fi
if $format_given && ! $report; then
    error_exit '--format используется вместе с --report или --all'
fi

require_commands python3 jq ping df free ss iptables ps awk date
overall=0
run_log="$LOG_DIR/admintool.log"

run_step() {
    local step=$1 started ended elapsed rc state
    shift
    started=$(date +%s%N)
    if "$@"; then
        rc=0
    else
        rc=$?
    fi
    ended=$(date +%s%N)
    elapsed=$(( (ended - started) / 1000000 ))

    state=ERROR
    case "$step:$rc" in
        health:0|logs:0|audit:0|respond:0|report:0) state=OK ;;
        health:1|logs:1) state=WARN ;;
        health:2|audit:2) state=CRIT ;;
    esac
    printf '%s | step=%s | code=%s | status=%s | duration_ms=%s\n' \
        "$(date '+%F %T')" "$step" "$rc" "$state" "$elapsed" >> "$run_log" \
        || error_exit 'Не удалось записать admintool.log'
    if [[ $state == ERROR ]]; then
        error_exit "Шаг $step завершился с кодом $rc"
    elif [[ $state == CRIT ]]; then
        overall=2
    elif [[ $state == WARN && $overall -eq 0 ]]; then
        overall=1
    fi
}

if $health; then
    run_step health bash "$ROOT_DIR/bin/health.sh"
fi
if $logs; then
    run_step logs python3 "$ROOT_DIR/py/logwatch.py" \
        --since 24h --top 5 --log /var/log/messages --out "$LOG_DIR/logwatch.json"
fi
if $audit; then
    run_step audit python3 "$ROOT_DIR/py/secaudit.py" --out "$LOG_DIR/secaudit.json"
fi
if $respond; then
    run_step respond bash "$ROOT_DIR/bin/respond.sh"
fi
if $report; then
    run_step report python3 "$ROOT_DIR/py/report.py" \
        --since 7d --format "$format" --out "$LOG_DIR/report.$format"
fi

printf '%s | completed | code=%s\n' "$(date '+%F %T')" "$overall" >> "$run_log" \
    || error_exit 'Не удалось записать admintool.log'
exit "$overall"

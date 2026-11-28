#!/usr/bin/env python3
"""Агрегированный JSON/HTML-отчёт по результатам admintool."""

import argparse
from datetime import datetime, timedelta
import html
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def duration(value):
    if not value.endswith("d") or not value[:-1].isdigit() or int(value[:-1]) < 1:
        raise argparse.ArgumentTypeError("Период задаётся как 7d")
    return timedelta(days=int(value[:-1]))


def read_json(path):
    try:
        with open(path, encoding="utf-8") as source:
            return json.load(source)
    except FileNotFoundError:
        return None


def in_period(stamp, start, end):
    try:
        value = datetime.fromisoformat(stamp)
        if value.tzinfo is None:
            value = value.replace(tzinfo=end.tzinfo)
        return start <= value <= end
    except (TypeError, ValueError):
        return False


def collect(log_dir, start, end, failed_limit):
    health = []
    for path in sorted(log_dir.glob("health_*.log")):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = line.partition(" | ")[0]
            try:
                parsed = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
                parsed = parsed.replace(tzinfo=end.tzinfo)
            except ValueError:
                continue
            if start <= parsed <= end:
                health.append(line)
    logwatch = read_json(log_dir / "logwatch.json")
    if logwatch and not in_period(logwatch.get("period", {}).get("to"), start, end):
        logwatch = None
    secaudit = read_json(log_dir / "secaudit.json")
    if secaudit and not in_period(secaudit.get("timestamp"), start, end):
        secaudit = None
    actions = []
    try:
        lines = (log_dir / "actions.log").read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except FileNotFoundError:
        lines = []
    for line in lines:
        stamp = line.partition(" | ")[0]
        try:
            parsed = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
            parsed = parsed.replace(tzinfo=end.tzinfo)
        except ValueError:
            continue
        if start <= parsed <= end:
            actions.append(line)
    if not any((health, logwatch, secaudit, actions)):
        return None
    counters = {"CRIT": 0, "WARN": 0, "OK": 0}
    for line in health:
        for level in counters:
            counters[level] += line.count(f"={level}(")
    if logwatch:
        counters["WARN"] += int(any(
            item["count"] > failed_limit for item in logwatch.get("top_failed_ips", [])
        ))
    if secaudit:
        accounts = secaudit.get("accounts", {})
        files = secaudit.get("files", {})
        ports = secaudit.get("ports", {})
        critical = sum(len(items) for items in (
            accounts.get("uid0_extra", []), accounts.get("empty_password", []),
            files.get("suid_suspicious", []), files.get("world_writable", []),
            files.get("mode_666", []), files.get("orphan", []),
            ports.get("unexpected_ports", []),
        ))
        counters["CRIT" if critical else "OK"] += 1
        if accounts.get("shadow_error"):
            counters["WARN"] += 1
    counters["WARN"] += sum(" | WARN | " in line for line in actions)
    return {
        "period": {"from": start.isoformat(), "to": end.isoformat()},
        "counters": counters, "health": health,
        "logwatch": logwatch, "secaudit": secaudit, "actions": actions,
    }


def table(headers, rows):
    heading = "".join(f"<th>{html.escape(str(value))}</th>" for value in headers)
    body = "".join("<tr>" + "".join(
        f"<td>{html.escape(str(value))}</td>" for value in row
    ) + "</tr>" for row in rows)
    return f"<table><thead><tr>{heading}</tr></thead><tbody>{body}</tbody></table>"


def render_html(data):
    watch = data["logwatch"] or {}
    audit = data["secaudit"] or {}
    accounts = audit.get("accounts", {})
    files = audit.get("files", {})
    errors = [(item["count"], item["pattern"]) for item in
              watch.get("top_errors", [])]
    ips = [(item["count"], item["ip"]) for item in
           watch.get("top_failed_ips", [])]
    findings = []
    findings.extend(("Дополнительный UID 0", item["name"]) for item in
                    accounts.get("uid0_extra", []))
    findings.extend(("Пустой пароль", name) for name in accounts.get("empty_password", []))
    findings.extend(("Bash без пароля", name) for name in
                    accounts.get("bash_without_password", []))
    findings.extend(("Пароль не истекает", item["user"]) for item in
                    accounts.get("password_expiry", []) if item.get("detail") == "never")
    for key, title in (("suid_suspicious", "SUID/SGID вне списка"),
                       ("world_writable", "Права 777"),
                       ("mode_666", "Права 666"),
                       ("home_executable_all", "Исполняемый в /home для всех"),
                       ("orphan", "Владелец не существует")):
        findings.extend((title, item["path"]) for item in files.get(key, []))
    ports = [(item["protocol"], item["endpoint"]) for item in
             audit.get("ports", {}).get("unexpected_ports", [])]
    counters = data["counters"]
    summary = " ".join(f"{key}: {counters[key]}" for key in ("CRIT", "WARN", "OK"))
    parts = ["<!doctype html><html lang='ru'><head><meta charset='utf-8'>",
             "<title>Отчёт admintool</title><style>body{font:16px sans-serif;max-width:1100px;"
             "margin:auto;padding:2em}table{border-collapse:collapse;width:100%}"
             "td,th{border:1px solid #aaa;padding:.4em;text-align:left}"
             "th{background:#eee}</style></head><body>",
             "<h1>Отчёт admintool</h1>", f"<p>{html.escape(summary)}</p>",
             "<h2>Здоровье системы</h2>",
             table(("Запись мониторинга",), ((line,) for line in data["health"])),
             "<h2>Топ ошибок</h2>", table(("Число", "Шаблон"), errors),
             "<h3>Топ IP</h3>", table(("Число", "IP"), ips),
             "<h2>Подозрительные учётки и файлы</h2>",
             table(("Категория", "Объект"), findings),
             "<h3>Нестандартные слушающие порты</h3>",
             table(("Протокол", "Адрес:порт"), ports),
             "<h2>Действия реагирования</h2>",
             table(("Запись",), ((line,) for line in data["actions"])),
             "</body></html>"]
    return "\n".join(parts)


def top_processes():
    result = subprocess.run(
        ["ps", "-eo", "pid,ppid,pcpu,pmem,comm", "--sort=-pcpu"],
        capture_output=True, text=True, errors="replace",
    )
    if result.returncode:
        raise OSError(result.stderr.strip() or "ps завершился с ошибкой")
    rows = []
    for line in result.stdout.splitlines()[1:6]:
        fields = line.split(maxsplit=4)
        if len(fields) == 5:
            rows.append(dict(zip(("pid", "ppid", "pcpu", "pmem", "comm"), fields)))
    return {"timestamp": datetime.now().astimezone().isoformat(), "processes": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", type=duration, default=timedelta(days=7))
    parser.add_argument("--format", choices=("json", "html"), default="html")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--top-processes", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.top_processes:
            result = top_processes()
            payload = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        else:
            end = datetime.now().astimezone()
            with open(ROOT / "conf/thresholds.json", encoding="utf-8") as config:
                failed_limit = json.load(config)["failed_logins"]
            if type(failed_limit) is not int or failed_limit < 0:
                raise ValueError("failed_logins должен быть неотрицательным целым числом")
            data = collect(ROOT / "logs", end - args.since, end, failed_limit)
            if data is None:
                print("report: нет данных за указанный период", file=sys.stderr)
                return 2
            payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n"
                       if args.format == "json" else render_html(data))
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(payload, encoding="utf-8")
            print(args.out)
        else:
            print(payload, end="")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"report: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())

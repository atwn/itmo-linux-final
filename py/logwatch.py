#!/usr/bin/env python3
"""Сводка ошибок и неудачных входов из syslog или journalctl."""

import argparse
from collections import Counter
from datetime import datetime, timedelta
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
ISO_LINE = re.compile(
    r"^(?P<date>\d{4}-\d\d-\d\dT\S+)\s+(?P<host>\S+)\s+"
    r"(?P<process>[^:]+):\s*(?P<text>.*)$"
)
SYSLOG_LINE = re.compile(
    r"^(?P<date>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<process>[^:]+):\s*(?P<text>.*)$"
)
ERROR = re.compile(r"error|fail|denied|crit|panic", re.I)
FAILED_IP = re.compile(
    r"(?:Failed password for(?: invalid user)?\s+\S+|Invalid user\s+\S+)"
    r".*?\bfrom\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b",
    re.I,
)
IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
PATH = re.compile(r"(?<!\w)/(?:[\w.+-]+/)*[\w.+-]+")
DURATION = re.compile(r"^(?P<number>[1-9]\d*)(?P<unit>[hd])$")


def parse_duration(value):
    match = DURATION.fullmatch(value)
    if not match:
        raise argparse.ArgumentTypeError("Период задаётся как 24h или 7d")
    number = int(match["number"])
    return timedelta(hours=number) if match["unit"] == "h" else timedelta(days=number)


def parse_line(line, now):
    match = ISO_LINE.match(line)
    if match:
        try:
            stamp = datetime.fromisoformat(match["date"].replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        match = SYSLOG_LINE.match(line)
        if not match:
            return None
        try:
            stamp = datetime.strptime(
                f"{now.year} {match['date']}", "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=now.tzinfo)
            if stamp > now + timedelta(days=1):
                stamp = stamp.replace(year=stamp.year - 1)
        except ValueError:
            return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=now.tzinfo)
    return {
        "timestamp": stamp,
        "host": match["host"],
        "process": match["process"],
        "text": match["text"],
    }


def normalize(message):
    message = IP.sub("IP", message)
    message = PATH.sub("PATH", message)
    message = re.sub(r"\d+", "N", message)
    return re.sub(r"\s+", " ", message).strip()


def analyze(lines, start, end, top=5):
    patterns = Counter()
    examples = {}
    failed_ips = Counter()
    total = unparsed = matched_errors = 0
    unparsed_examples = []
    for line in lines:
        record = parse_line(line.rstrip("\n"), end)
        if record is None:
            unparsed += 1
            total += 1
            if len(unparsed_examples) < 5:
                unparsed_examples.append(line.rstrip("\n"))
            continue
        if not start <= record["timestamp"] <= end:
            continue
        total += 1
        message = record["text"]
        if ERROR.search(message):
            matched_errors += 1
            pattern = normalize(message)
            patterns[pattern] += 1
            examples.setdefault(pattern, message)
        match = FAILED_IP.search(message)
        if match:
            try:
                address = ipaddress.IPv4Address(match["ip"])
            except ipaddress.AddressValueError:
                continue
            failed_ips[str(address)] += 1
    return {
        "period": {"from": start.isoformat(), "to": end.isoformat()},
        "counts": {
            "total": total,
            "matched_errors": matched_errors,
            "unparsed": unparsed,
        },
        "unparsed_examples": unparsed_examples,
        "top_errors": [
            {"pattern": pattern, "count": count, "example": examples[pattern]}
            for pattern, count in patterns.most_common(top)
        ],
        "top_failed_ips": [
            {"ip": address, "count": count}
            for address, count in failed_ips.most_common(5)
        ],
    }


def read_lines(args, start):
    if args.source == "journal":
        command = [
            "journalctl", "--since", start.strftime("%Y-%m-%d %H:%M:%S"),
            "-o", "short-iso", "--no-pager"
        ]
        result = subprocess.run(command, capture_output=True, text=True, errors="replace")
        if result.returncode:
            raise OSError(result.stderr.strip() or "journalctl завершился с ошибкой")
        return result.stdout.splitlines()
    with open(args.log, encoding="utf-8", errors="replace") as source:
        return source.readlines()


def print_table(report):
    counts = report["counts"]
    print(f"Строк: {counts['total']}; ошибок: {counts['matched_errors']}; "
          f"не разобрано: {counts['unparsed']}")
    print("Топ ошибок:")
    for item in report["top_errors"]:
        print(f"  {item['count']:>5}  {item['pattern']}")
    print("Топ IP с неудачными входами:")
    for item in report["top_failed_ips"]:
        print(f"  {item['count']:>5}  {item['ip']}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", type=parse_duration, default=timedelta(hours=24))
    parser.add_argument("--top", type=int, default=5)
    parser.add_argument("--source", choices=("file", "journal"), default="file")
    parser.add_argument("--log", default="/var/log/messages")
    parser.add_argument("--out", type=Path, default=ROOT / "logs/logwatch.json")
    args = parser.parse_args(argv)
    if args.top < 1:
        parser.error("--top должен быть положительным числом")
    end = datetime.now().astimezone()
    start = end - args.since
    try:
        lines = read_lines(args, start)
        with open(ROOT / "conf/thresholds.json", encoding="utf-8") as config:
            limit = json.load(config)["failed_logins"]
        if not isinstance(limit, int) or limit < 0:
            raise ValueError("failed_logins должен быть целым неотрицательным числом")
        report = analyze(lines, start, end, args.top)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as output:
            json.dump(report, output, ensure_ascii=False, indent=2)
            output.write("\n")
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        print(f"logwatch: {error}", file=sys.stderr)
        return 2
    print_table(report)
    return int(any(item["count"] > limit for item in report["top_failed_ips"]))


if __name__ == "__main__":
    sys.exit(main())

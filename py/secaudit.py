#!/usr/bin/env python3
"""Аудит учётных записей, файлов и слушающих портов."""

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
STANDARD_PRIVILEGED = {
    "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/mount",
    "/usr/bin/umount", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/newgrp",
    "/usr/bin/gpasswd", "/usr/bin/pkexec", "/usr/bin/crontab",
    "/usr/bin/wall", "/usr/bin/write", "/usr/bin/ssh-agent",
    "/usr/libexec/openssh/ssh-keysign", "/usr/sbin/pam_timestamp_check",
}
EXPECTED_PORTS = {22, 2222, 80, 443, 445, 53, 123, 25}


def parse_passwd(text):
    accounts = []
    malformed = []
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split(":")
        if len(fields) != 7:
            malformed.append(number)
            continue
        try:
            uid, gid = int(fields[2]), int(fields[3])
        except ValueError:
            malformed.append(number)
            continue
        accounts.append({
            "name": fields[0], "uid": uid, "gid": gid,
            "home": fields[5], "shell": fields[6],
        })
    return accounts, malformed


def privileged_mode(mode):
    return bool(mode & (stat.S_ISUID | stat.S_ISGID))


def walk_files(roots, skipped):
    visited_roots = set()
    visited_files = set()
    for root in roots:
        canonical = os.path.realpath(root)
        if canonical in visited_roots or not os.path.isdir(root):
            continue
        visited_roots.add(canonical)

        def onerror(error):
            skipped.append({"path": error.filename, "reason": str(error)})

        for directory, _, filenames in os.walk(root, onerror=onerror):
            for name in filenames:
                path = os.path.join(directory, name)
                try:
                    info = os.stat(path, follow_symlinks=False)
                except (PermissionError, FileNotFoundError, OSError) as error:
                    skipped.append({"path": path, "reason": str(error)})
                    continue
                if stat.S_ISREG(info.st_mode):
                    canonical = os.path.realpath(path)
                    if canonical in visited_files:
                        continue
                    visited_files.add(canonical)
                    yield path, info


def password_expiry(name):
    try:
        result = subprocess.run(
            ["chage", "-l", name], capture_output=True, text=True,
            errors="replace", env={**os.environ, "LC_ALL": "C"},
        )
    except OSError as error:
        return {"user": name, "expired": None, "detail": str(error)}
    if result.returncode:
        return {"user": name, "expired": None, "detail": result.stderr.strip()}
    for line in result.stdout.splitlines():
        if line.startswith("Password expires"):
            value = line.partition(":")[2].strip()
            if value.lower() == "never":
                return {"user": name, "expired": False, "detail": "never"}
            try:
                expires = datetime.strptime(value, "%b %d, %Y")
                return {"user": name, "expired": expires < datetime.now(),
                        "detail": value}
            except ValueError:
                return {"user": name, "expired": None, "detail": value}
    return {"user": name, "expired": None, "detail": "not reported"}


def audit_accounts(passwd_path, shadow_path):
    with open(passwd_path, encoding="utf-8", errors="replace") as source:
        accounts, malformed = parse_passwd(source.read())
    shadow = {}
    shadow_error = None
    try:
        with open(shadow_path, encoding="utf-8", errors="replace") as source:
            for line in source:
                fields = line.rstrip("\n").split(":")
                if len(fields) > 1:
                    shadow[fields[0]] = fields[1]
    except (PermissionError, FileNotFoundError) as error:
        shadow_error = str(error)
    active = [account for account in accounts if account["shell"] in
              ("/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh")]
    return {
        "uid0_extra": [item for item in accounts
                       if item["uid"] == 0 and item["name"] != "root"],
        "empty_password": [name for name, value in shadow.items() if value == ""],
        "bash_without_password": [item["name"] for item in active
                                  if item["shell"].endswith("bash")
                                  and shadow.get(item["name"]) == ""],
        "nologin": [item["name"] for item in accounts
                    if item["shell"].endswith("nologin")],
        "password_expiry": [password_expiry(item["name"]) for item in active],
        "malformed_passwd_lines": malformed,
        "shadow_error": shadow_error,
        "known_uids": sorted({item["uid"] for item in accounts}),
    }


def audit_files(known_uids):
    skipped = []
    suid_sgid = []
    suspicious = []
    world_writable = []
    mode_666 = []
    home_executable = []
    orphan = []
    for path, info in walk_files(("/usr", "/bin", "/sbin", "/opt"), skipped):
        if privileged_mode(info.st_mode):
            item = {"path": path, "mode": oct(stat.S_IMODE(info.st_mode))}
            suid_sgid.append(item)
            if os.path.realpath(path) not in STANDARD_PRIVILEGED:
                suspicious.append(item)
    for path, info in walk_files(("/etc", "/home"), skipped):
        mode = stat.S_IMODE(info.st_mode)
        item = {"path": path, "mode": oct(mode), "uid": info.st_uid}
        if mode & 0o777 == 0o777:
            world_writable.append(item)
        if mode & 0o777 == 0o666:
            mode_666.append(item)
        if path.startswith("/home/") and mode & 0o111 == 0o111:
            home_executable.append(item)
        if info.st_uid not in known_uids:
            orphan.append(item)
    return {
        "suid_sgid": suid_sgid, "suid_suspicious": suspicious,
        "world_writable": world_writable, "mode_666": mode_666,
        "home_executable_all": home_executable, "orphan": orphan,
        "skipped": skipped,
    }


def audit_ports():
    result = subprocess.run(["ss", "-tulpn"], capture_output=True, text=True,
                            errors="replace")
    if result.returncode:
        raise OSError(result.stderr.strip() or "ss завершился с ошибкой")
    listening = []
    unexpected = []
    for line in result.stdout.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ("tcp", "udp"):
            continue
        match = re.search(r":(\d+)$", fields[4])
        if not match:
            continue
        port = int(match[1])
        item = {"protocol": fields[0], "endpoint": fields[4], "port": port}
        listening.append(item)
        if port not in EXPECTED_PORTS:
            unexpected.append(item)
    return {"listening": listening, "unexpected_ports": unexpected}


def finding_counts(accounts, files, ports):
    return {
        "uid0": len(accounts["uid0_extra"]),
        "empty_password": len(accounts["empty_password"]),
        "suid_suspicious": len(files["suid_suspicious"]),
        "world_writable": len(files["world_writable"]),
        "mode_666": len(files["mode_666"]),
        "orphan": len(files["orphan"]),
        "unexpected_ports": len(ports["unexpected_ports"]),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "logs/secaudit.json")
    args = parser.parse_args(argv)
    try:
        accounts = audit_accounts("/etc/passwd", "/etc/shadow")
        files = audit_files(set(accounts.pop("known_uids")))
        ports = audit_ports()
        report = {
            "timestamp": datetime.now().astimezone().isoformat(),
            "accounts": accounts, "files": files, "ports": ports,
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as output:
            json.dump(report, output, ensure_ascii=False, indent=2)
            output.write("\n")
    except (OSError, ValueError) as error:
        print(f"secaudit: {error}", file=sys.stderr)
        return 3
    counts = finding_counts(accounts, files, ports)
    level = "CRIT" if any(counts.values()) else "OK"
    print(f"{level}: " + ", ".join(f"{key}={value}" for key, value in counts.items()))
    if accounts["shadow_error"]:
        print("WARN: /etc/shadow не прочитан; проверка паролей неполная")
    print(f"Пропущено файлов/каталогов: {len(files['skipped'])}")
    return 2 if level == "CRIT" else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
import fcntl
import json
import os
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone

BASE_DIR = "/opt/accounts"
ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.json")
STATE_FILE = os.path.join(BASE_DIR, "state.json")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
LOCK_FILE = os.path.join(BASE_DIR, ".lock")
LOG_FILE = os.path.join(BASE_DIR, "tracker.log")
CST = timezone(timedelta(hours=8))


def log(msg):
    line = f"[{datetime.now(CST).strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


class FileLock:
    def __enter__(self):
        self.f = open(LOCK_FILE, "a+")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        try:
            fcntl.flock(self.f, fcntl.LOCK_UN)
        finally:
            self.f.close()


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except Exception:
        return subprocess.CompletedProcess(cmd, 1, "", "")


def chain_name(account_id):
    s = re.sub(r"[^A-Za-z0-9_]", "_", str(account_id)).upper()
    return "ACCT_" + s[:24]


def ensure_rules(account):
    chain = chain_name(account["id"])
    tcp_port = str(account.get("tcp_port"))
    udp_port = str(account.get("udp_port"))
    if run(["iptables", "-L", chain, "-n"]).returncode != 0:
        run(["iptables", "-N", chain])
    aid = account["id"]
    rules = [
        ["-p", "tcp", "--dport", tcp_port, "-m", "comment", "--comment", f"acct-{aid}-tcp-in", "-j", "RETURN"],
        ["-p", "tcp", "--sport", tcp_port, "-m", "comment", "--comment", f"acct-{aid}-tcp-out", "-j", "RETURN"],
        ["-p", "udp", "--dport", udp_port, "-m", "comment", "--comment", f"acct-{aid}-udp-in", "-j", "RETURN"],
        ["-p", "udp", "--sport", udp_port, "-m", "comment", "--comment", f"acct-{aid}-udp-out", "-j", "RETURN"],
    ]
    for r in rules:
        if run(["iptables", "-C", chain] + r).returncode != 0:
            run(["iptables", "-A", chain] + r)
    for parent in ("INPUT", "OUTPUT"):
        if run(["iptables", "-C", parent, "-j", chain]).returncode != 0:
            run(["iptables", "-I", parent, "1", "-j", chain])
    return chain


def read_counter(chain):
    res = run(["iptables", "-L", chain, "-v", "-n", "-x"])
    total = 0
    for line in res.stdout.splitlines():
        if "acct-" not in line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            total += int(parts[1])
    return total


def add_month(dt):
    y, m = dt.year, dt.month + 1
    if m > 12:
        y += 1
        m = 1
    return dt.replace(year=y, month=m)


def cycle_start(now, day, hour, minute):
    day = max(1, min(int(day), 28))
    cand = now.replace(day=day, hour=hour, minute=minute, second=0, microsecond=0)
    if cand > now:
        y, m = cand.year, cand.month - 1
        if m < 1:
            y -= 1
            m = 12
        cand = cand.replace(year=y, month=m)
    return cand


def service_active(name):
    return run(["systemctl", "is-active", name]).stdout.strip() == "active"


def start_services(account):
    for svc in (account.get("xray_service"), account.get("hy2_service")):
        if svc and not service_active(svc):
            run(["systemctl", "start", svc])


def stop_services(account):
    for svc in (account.get("hy2_service"), account.get("xray_service")):
        if svc and service_active(svc):
            run(["systemctl", "stop", svc])


def tick():
    cfg = load_json(CONFIG_FILE, {})
    cycle = cfg.get("cycle", {})
    day = int(cycle.get("day", 18))
    hour = int(cycle.get("hour", 20))
    minute = int(cycle.get("minute", 48))
    with FileLock():
        accounts_data = load_json(ACCOUNTS_FILE, {"accounts": []})
        accounts = accounts_data.get("accounts", [])
        state = load_json(STATE_FILE, {"accounts": {}})
        states = state.setdefault("accounts", {})
        now = datetime.now(CST)
        valid_ids = set()
        for account in accounts:
            aid = account["id"]
            valid_ids.add(aid)
            chain = ensure_rules(account)
            counter = read_counter(chain)
            st = states.get(aid)
            if not st:
                cs = cycle_start(now, day, hour, minute)
                st = {"cycle_start": cs.isoformat(), "used": 0, "last_counter": counter, "blocked": False}
                states[aid] = st
            cs = datetime.fromisoformat(st["cycle_start"])
            if now >= add_month(cs):
                was_blocked = bool(st.get("blocked"))
                st["cycle_start"] = cycle_start(now, day, hour, minute).isoformat()
                st["used"] = 0
                st["last_counter"] = counter
                st["blocked"] = False
                log(f"{aid}: new cycle, quota reset")
                if was_blocked and account.get("enabled", True):
                    start_services(account)
                    log(f"{aid}: services restarted after cycle reset")
            last = int(st.get("last_counter", 0))
            delta = counter - last if counter >= last else counter
            st["used"] = int(st.get("used", 0)) + max(0, delta)
            st["last_counter"] = counter
            quota_gb = account.get("quota_gb")
            if account.get("enabled", True) and quota_gb is not None:
                quota_bytes = int(float(quota_gb) * 1024 ** 3)
                if st["used"] >= quota_bytes and not st.get("blocked"):
                    stop_services(account)
                    st["blocked"] = True
                    log(f"{aid}: quota reached ({st['used']}/{quota_bytes}), services stopped")
        # clean deleted accounts
        for aid in list(states.keys()):
            if aid not in valid_ids:
                del states[aid]
        state["updated_at"] = now.strftime("%Y-%m-%d %H:%M:%S")
        save_json(STATE_FILE, state)


if __name__ == "__main__":
    log("tracker started")
    while True:
        try:
            tick()
        except Exception as e:
            log(f"error: {e}")
        time.sleep(15)

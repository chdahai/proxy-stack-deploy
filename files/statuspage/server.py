#!/usr/bin/env python3
import json
import os
import socket
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def _detect_iface():
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 1 and parts[1] == "00000000":
                    return parts[0]
    except Exception:
        pass
    return "eth0"


IFACE = os.environ.get("STATUS_IFACE") or _detect_iface()
QUOTA_BYTES = 1024 * 1024 ** 3  # 1024 GB
PORT = 8080
HOST = "0.0.0.0"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(BASE_DIR, "traffic_state.json")
OFFSET_FILE = os.path.join(BASE_DIR, "traffic_offset.json")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
CST = timezone(timedelta(hours=8))

_cache_lock = threading.Lock()
_traffic_lock = threading.Lock()
_ext_cache = {"t": 0.0, "data": None}
_cpu_state = {"prev": None}
_svc_cache = {"t": 0.0, "data": None}
_ry_cache = {"t": 0.0, "data": None}


def get_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def fetch_rainyun():
    cfg = get_config()
    token = str(cfg.get("rainyun_token") or "").strip()
    if not token:
        return None
    now = time.time()
    with _cache_lock:
        if _ry_cache["data"] is not None and now - _ry_cache["t"] < 60:
            return _ry_cache["data"]
    try:
        req = urllib.request.Request(
            "https://api.v2.rainyun.com/product/rcs/?options=%7B%7D",
            headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/json",
                "User-Agent": "StatusPage/1.0",
            },
        )
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
        recs = (data.get("data") or {}).get("Records") or []
        sid = str(cfg.get("server_id") or "")
        rec = None
        for x in recs:
            if sid and str(x.get("ID")) == sid:
                rec = x
                break
        if rec is None and recs:
            rec = recs[0]
        if rec is None:
            return None
        plan = rec.get("Plan") or {}
        quota = int(plan.get("traffic_base_gb") or 1024) * 1024 ** 3
        remaining = max(0, int(rec.get("TrafficBytes") or 0))
        used = max(0, quota - remaining)
        reset_ts = int(rec.get("TrafficResetDate") or 0)
        reset_at = datetime.fromtimestamp(reset_ts, CST).strftime("%Y-%m-%d %H:%M") if reset_ts else ""
        out = {
            "source": "雨云官方 API",
            "official": True,
            "quota": quota,
            "remaining": remaining,
            "total": used,
            "percent": round(min(100.0, used * 100.0 / quota), 2) if quota else 0,
            "today": int(rec.get("TrafficBytesToday") or 0),
            "reset_at": reset_at,
            "month": reset_at,
            "status": rec.get("Status", ""),
            "rx": None,
            "tx": None,
            "interface": IFACE,
        }
        with _cache_lock:
            _ry_cache["t"] = time.time()
            _ry_cache["data"] = out
        return out
    except Exception:
        return None


def run(cmd, timeout=5):
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=timeout).decode(errors="replace")
    except Exception:
        return ""


def read_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def get_traffic():
    official = fetch_rainyun()
    if official is not None:
        return official
    state = update_traffic_state()
    offset = 0
    try:
        if os.path.exists(OFFSET_FILE):
            with open(OFFSET_FILE, "r", encoding="utf-8") as f:
                offset = int(json.load(f).get("used_bytes", 0))
    except Exception:
        offset = 0
    rx = int(state.get("rx", 0))
    tx = int(state.get("tx", 0))
    total = rx + tx + max(0, offset)
    month = state.get("month", datetime.now(CST).strftime("%Y-%m"))
    remaining = max(0, QUOTA_BYTES - total)
    percent = min(100.0, total * 100.0 / QUOTA_BYTES) if QUOTA_BYTES else 0
    return {
        "month": month,
        "rx": rx,
        "tx": tx,
        "offset": max(0, offset),
        "total": total,
        "quota": QUOTA_BYTES,
        "remaining": remaining,
        "percent": round(percent, 2),
        "source": "本地统计（/proc/net/dev，API 不可用时兜底）",
        "official": False,
        "interface": IFACE,
        "since": state.get("since", ""),
    }


def _read_iface_counters():
    for line in read_file("/proc/net/dev").splitlines():
        if ":" in line:
            name, rest = line.split(":", 1)
            if name.strip() == IFACE:
                f = rest.split()
                if len(f) >= 9:
                    return int(f[0]), int(f[8])
    return None


def update_traffic_state():
    with _traffic_lock:
        now = datetime.now(CST)
        month = now.strftime("%Y-%m")
        state = {"month": month, "rx": 0, "tx": 0, "last_rx": 0, "last_tx": 0, "since": now.isoformat(timespec="seconds")}
        try:
            if os.path.exists(STATE_FILE):
                with open(STATE_FILE, "r", encoding="utf-8") as f:
                    state = json.load(f)
        except Exception:
            pass
        cur = _read_iface_counters()
        if cur is None:
            return state
        crx, ctx = cur
        lrx = int(state.get("last_rx", crx))
        ltx = int(state.get("last_tx", ctx))
        drx = crx - lrx if crx >= lrx else crx
        dtx = ctx - ltx if ctx >= ltx else ctx
        if state.get("month") != month:
            state = {"month": month, "rx": max(0, drx), "tx": max(0, dtx), "last_rx": crx, "last_tx": ctx, "since": now.isoformat(timespec="seconds")}
        else:
            state["rx"] = int(state.get("rx", 0)) + max(0, drx)
            state["tx"] = int(state.get("tx", 0)) + max(0, dtx)
            state["last_rx"] = crx
            state["last_tx"] = ctx
            state.setdefault("since", now.isoformat(timespec="seconds"))
        try:
            tmp = STATE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(state, f)
            os.replace(tmp, STATE_FILE)
        except Exception:
            pass
        return state


def get_cpu_percent():
    raw = read_file("/proc/stat").splitlines()
    if not raw:
        return 0.0
    parts = raw[0].split()
    if len(parts) < 5:
        return 0.0
    vals = [int(x) for x in parts[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    prev = _cpu_state.get("prev")
    _cpu_state["prev"] = (total, idle)
    if prev:
        dt = total - prev[0]
        di = idle - prev[1]
        if dt > 0:
            return round(max(0.0, min(100.0, (dt - di) * 100.0 / dt)), 1)
    if total > 0:
        return round(max(0.0, min(100.0, (total - idle) * 100.0 / total)), 1)
    return 0.0


def get_memory():
    info = {}
    for line in read_file("/proc/meminfo").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parts = v.strip().split()
            if parts:
                info[k] = int(parts[0]) * 1024
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    used = max(0, total - avail)
    pct = round(used * 100.0 / total, 1) if total else 0
    return {"total": total, "used": used, "available": avail, "percent": pct}


def get_disk():
    try:
        st = os.statvfs("/")
        total = st.f_frsize * st.f_blocks
        free = st.f_frsize * st.f_bavail
        used = total - free
        pct = round(used * 100.0 / total, 1) if total else 0
        return {"total": total, "used": used, "free": free, "percent": pct}
    except Exception:
        return {"total": 0, "used": 0, "free": 0, "percent": 0}


def get_uptime():
    raw = read_file("/proc/uptime").split()
    try:
        return float(raw[0])
    except Exception:
        return 0.0


def tcp_up(port, host="127.0.0.1", timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def get_services():
    now = time.time()
    with _cache_lock:
        if _svc_cache["data"] is not None and now - _svc_cache["t"] < 10:
            return _svc_cache["data"]
    ss_out = run(["ss", "-lntup"], 4)
    try:
        with open("/opt/accounts/accounts.json", "r", encoding="utf-8") as f:
            accounts = json.load(f).get("accounts", [])
    except Exception:
        accounts = []
    services = []
    if not accounts:
        accounts = [{
            "id": "main", "type": "main", "enabled": True,
            "tcp_port": 443, "udp_port": 8443,
            "xray_service": "xray", "hy2_service": "hysteria-server",
        }]
    for acc in accounts:
        if not acc.get("enabled", True):
            continue
        is_main = acc.get("type") == "main" or acc.get("id") == "main"
        label = "主账号" if is_main else str(acc.get("name") or acc.get("id"))
        tcp = int(acc.get("tcp_port") or 0)
        udp = int(acc.get("udp_port") or 0)
        xs = acc.get("xray_service")
        hs = acc.get("hy2_service")
        xray_up = bool(xs) and run(["systemctl", "is-active", xs], 3).strip() == "active" and tcp_up(tcp)
        hy2_up = bool(hs) and run(["systemctl", "is-active", hs], 3).strip() == "active" and (f":{udp}" in ss_out)
        services.append({"name": "Xray Reality" if is_main else f"{label} Xray", "port": f"{tcp}/TCP", "up": xray_up})
        services.append({"name": "Hysteria2" if is_main else f"{label} HY2", "port": f"{udp}/UDP", "up": hy2_up})
    services.append({"name": "SSH", "port": "22/TCP", "up": tcp_up(22)})
    with _cache_lock:
        _svc_cache["t"] = now
        _svc_cache["data"] = services
    return services


def http_probe(url, timeout=4.0):
    t0 = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 StatusPage/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code = r.status
        ms = round((time.time() - t0) * 1000)
        return {"up": 200 <= code < 400, "code": code, "ms": ms}
    except Exception as e:
        ms = round((time.time() - t0) * 1000)
        return {"up": False, "code": 0, "ms": ms, "error": str(e)[:80]}


def get_external():
    now = time.time()
    with _cache_lock:
        if _ext_cache["data"] is not None and now - _ext_cache["t"] < 30:
            return _ext_cache["data"]
    data = [
        {"name": "Google", "target": "google.com/generate_204", **http_probe("https://www.google.com/generate_204")},
        {"name": "Cloudflare", "target": "cp.cloudflare.com/generate_204", **http_probe("https://cp.cloudflare.com/generate_204")},
    ]
    with _cache_lock:
        _ext_cache["t"] = now
        _ext_cache["data"] = data
    return data


def get_family():
    try:
        with open("/opt/accounts/accounts.json", "r", encoding="utf-8") as f:
            accs = json.load(f).get("accounts", [])
        with open("/opt/accounts/state.json", "r", encoding="utf-8") as f:
            states = json.load(f).get("accounts", {})
        subs = [a for a in accs if a.get("type") == "sub"]
        if not subs:
            return None
        quota = 0
        used = 0
        blocked = False
        cycles = []
        for acc in subs:
            st = states.get(acc["id"], {})
            qgb = acc.get("quota_gb")
            if qgb is not None:
                quota += int(float(qgb) * 1024 ** 3)
            used += int(st.get("used", 0))
            blocked = blocked or bool(st.get("blocked"))
            if st.get("cycle_start"):
                cycles.append(st.get("cycle_start"))
        return {
            "quota": quota,
            "used": used,
            "remaining": max(0, quota - used) if quota else 0,
            "percent": round(min(100.0, used * 100.0 / quota), 2) if quota else 0,
            "blocked": blocked,
            "cycle_start": max(cycles) if cycles else "",
        }
    except Exception:
        return None


def get_status():
    now = datetime.now(CST)
    return {
        "time": now.strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": socket.gethostname(),
        "traffic": get_traffic(),
        "family": get_family(),
        "system": {
            "cpu": get_cpu_percent(),
            "cores": os.cpu_count() or 1,
            "load": [round(x, 2) for x in os.getloadavg()],
            "memory": get_memory(),
            "disk": get_disk(),
            "uptime": get_uptime(),
        },
        "services": get_services(),
        "external": get_external(),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "StatusPage/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _is_allowed(self):
        cfg = get_config()
        allowed = cfg.get("allowed_ips") or ["127.0.0.1", "::1", "64.178.99.101"]
        ip = self.client_address[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip in allowed

    def do_GET(self):
        if not self._is_allowed():
            self._send(403, "Forbidden: 仅连接代理后可访问", "text/plain; charset=utf-8")
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            html = read_file(os.path.join(BASE_DIR, "index.html"))
            self._send(200, html, "text/html; charset=utf-8")
        elif path == "/api/status":
            try:
                body = json.dumps(get_status(), ensure_ascii=False)
                self._send(200, body, "application/json; charset=utf-8")
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)}), "application/json; charset=utf-8")
        else:
            self._send(404, "not found", "text/plain; charset=utf-8")


def _sampler():
    while True:
        try:
            update_traffic_state()
        except Exception:
            pass
        time.sleep(5)


if __name__ == "__main__":
    update_traffic_state()
    threading.Thread(target=_sampler, daemon=True).start()
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()

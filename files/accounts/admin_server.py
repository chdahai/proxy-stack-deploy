#!/usr/bin/env python3
import fcntl
import hashlib
import hmac
import json
import os
import pwd
import grp
import re
import secrets
import shutil
import socket
import string
import subprocess
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = "/opt/accounts"
ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.json")
STATE_FILE = os.path.join(BASE_DIR, "state.json")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
AUTH_FILE = os.path.join(BASE_DIR, "auth.json")
LOCK_FILE = os.path.join(BASE_DIR, ".lock")
HTML_FILE = os.path.join(BASE_DIR, "admin.html")
STATUSPAGE_CONFIG = "/opt/statuspage/config.json"
CST = timezone(timedelta(hours=8))

_sessions = {}
_sessions_lock = threading.Lock()
_login_attempts = {}
_ry_cache = {"t": 0.0, "data": None}
_ry_lock = threading.Lock()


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
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except Exception as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


def chain_name(account_id):
    s = re.sub(r"[^A-Za-z0-9_]", "_", str(account_id)).upper()
    return "ACCT_" + s[:24]


def read_counter(account):
    chain = chain_name(account["id"])
    res = run(["iptables", "-L", chain, "-v", "-n", "-x"])
    total = 0
    for line in res.stdout.splitlines():
        if "acct-" not in line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            total += int(parts[1])
    return total


def remove_chain(account):
    chain = chain_name(account["id"])
    for parent in ("INPUT", "OUTPUT"):
        run(["iptables", "-D", parent, "-j", chain])
    run(["iptables", "-F", chain])
    run(["iptables", "-X", chain])


def service_active(name):
    if not name:
        return False
    return run(["systemctl", "is-active", name]).stdout.strip() == "active"


def start_services(account):
    for svc in (account.get("xray_service"), account.get("hy2_service")):
        if svc and not service_active(svc):
            run(["systemctl", "start", svc])


def stop_services(account):
    for svc in (account.get("hy2_service"), account.get("xray_service")):
        if svc and service_active(svc):
            run(["systemctl", "stop", svc])


def add_month(dt):
    y, m = dt.year, dt.month + 1
    if m > 12:
        y += 1
        m = 1
    return dt.replace(year=y, month=m)


def cycle_start(now, cfg):
    c = cfg.get("cycle", {})
    day = max(1, min(int(c.get("day", 18)), 28))
    hour = int(c.get("hour", 20))
    minute = int(c.get("minute", 48))
    cand = now.replace(day=day, hour=hour, minute=minute, second=0, microsecond=0)
    if cand > now:
        y, m = cand.year, cand.month - 1
        if m < 1:
            y -= 1
            m = 12
        cand = cand.replace(year=y, month=m)
    return cand


def get_cfg():
    return load_json(CONFIG_FILE, {})


def fetch_rainyun():
    cfg = load_json(STATUSPAGE_CONFIG, {})
    token = str(cfg.get("rainyun_token") or "").strip()
    if not token:
        return None
    now = time.time()
    with _ry_lock:
        if _ry_cache["data"] is not None and now - _ry_cache["t"] < 60:
            return _ry_cache["data"]
    try:
        req = urllib.request.Request(
            "https://api.v2.rainyun.com/product/rcs/?options=%7B%7D",
            headers={"Authorization": "Bearer " + token, "Accept": "application/json", "User-Agent": "AdminPanel/1.0"},
        )
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
        recs = (data.get("data") or {}).get("Records") or []
        sid = str(cfg.get("server_id") or "")
        rec = next((x for x in recs if sid and str(x.get("ID")) == sid), recs[0] if recs else None)
        if not rec:
            return None
        plan = rec.get("Plan") or {}
        quota = int(plan.get("traffic_base_gb") or 1024) * 1024 ** 3
        remaining = max(0, int(rec.get("TrafficBytes") or 0))
        used = max(0, quota - remaining)
        reset_ts = int(rec.get("TrafficResetDate") or 0)
        out = {
            "quota": quota,
            "used": used,
            "remaining": remaining,
            "percent": round(min(100.0, used * 100.0 / quota), 2) if quota else 0,
            "reset_at": datetime.fromtimestamp(reset_ts, CST).strftime("%Y-%m-%d %H:%M") if reset_ts else "",
        }
        with _ry_lock:
            _ry_cache["t"] = time.time()
            _ry_cache["data"] = out
        return out
    except Exception:
        return None


def verify_password(password):
    auth = load_json(AUTH_FILE, {})
    salt = bytes.fromhex(auth.get("salt", ""))
    expected = auth.get("hash", "")
    iterations = int(auth.get("iterations", 200000))
    if not salt or not expected:
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()
    return hmac.compare_digest(calc, expected)


def create_session():
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    with _sessions_lock:
        _sessions[token] = {"csrf": csrf, "exp": time.time() + 12 * 3600}
    return token, csrf


def get_session(token):
    if not token:
        return None
    with _sessions_lock:
        s = _sessions.get(token)
        if not s:
            return None
        if s["exp"] < time.time():
            _sessions.pop(token, None)
            return None
        return dict(s)


def remove_session(token):
    with _sessions_lock:
        _sessions.pop(token, None)


def sanitize_name(name):
    name = str(name or "").strip()
    return name[:30] or "未命名"


def next_account_id(accounts):
    ids = {a["id"] for a in accounts}
    n = 2
    while f"sub{n}" in ids:
        n += 1
    return f"sub{n}"


def port_free_tcp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def port_free_udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def allocate_ports(accounts):
    used = {22, 443, 8080, 8081, 8443}
    for a in accounts:
        used.add(int(a.get("tcp_port", 0)))
        used.add(int(a.get("udp_port", 0)))
    tcp = 4443
    udp = 4444
    while True:
        if tcp not in used and udp not in used and tcp < 60000 and udp < 60000 and port_free_tcp(tcp) and port_free_udp(udp):
            return tcp, udp
        tcp += 2
        udp += 2


def generate_x25519():
    out = run(["/usr/local/bin/xray", "x25519"]).stdout
    priv = re.search(r"PrivateKey:\s*(\S+)", out)
    pub = re.search(r"(?:Password|PublicKey):\s*(\S+)", out)
    if not priv or not pub:
        raise RuntimeError("xray x25519 failed")
    return priv.group(1), pub.group(1)


def write_owner(path, user, group, mode):
    try:
        uid = pwd.getpwnam(user).pw_uid
        gid = grp.getgrnam(group).gr_gid
        os.chown(path, uid, gid)
    except Exception:
        pass
    os.chmod(path, mode)


def create_account(name, quota_gb):
    name = sanitize_name(name)
    try:
        quota_gb = float(quota_gb)
    except Exception:
        raise ValueError("配额必须是数字")
    if quota_gb <= 0 or quota_gb > 1024:
        raise ValueError("配额需在 0-1024 GB 之间")
    cfg = get_cfg()
    with FileLock():
        data = load_json(ACCOUNTS_FILE, {"accounts": []})
        accounts = data.setdefault("accounts", [])
        aid = next_account_id(accounts)
        tcp_port, udp_port = allocate_ports(accounts)
        xray_uuid = str(uuid.uuid4())
        priv, pub = generate_x25519()
        short_id = secrets.token_hex(8)
        hy2_pass = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
        xray_service = f"xray-{aid}"
        hy2_service = f"hysteria-{aid}"
        xray_conf = f"/usr/local/etc/xray/{aid}.json"
        hy2_dir = f"/etc/hysteria-{aid}"
        hy2_conf = f"{hy2_dir}/config.yaml"

        xray_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "listen": "0.0.0.0",
                    "port": tcp_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": xray_uuid, "flow": "xtls-rprx-vision", "email": f"{aid}@local"}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "show": False,
                            "dest": "www.apple.com:443",
                            "xver": 0,
                            "serverNames": ["www.apple.com"],
                            "privateKey": priv,
                            "shortIds": [short_id],
                        },
                    },
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                }
            ],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
        }
        with open(xray_conf, "w", encoding="utf-8") as f:
            json.dump(xray_cfg, f, ensure_ascii=False, indent=2)
        write_owner(xray_conf, "xray", "xray", 0o640)

        os.makedirs(hy2_dir, exist_ok=True)
        shutil.copy2("/etc/hysteria/server.crt", f"{hy2_dir}/server.crt")
        shutil.copy2("/etc/hysteria/server.key", f"{hy2_dir}/server.key")
        hy2_cfg = f"""listen: :{udp_port}
tls:
  cert: {hy2_dir}/server.crt
  key: {hy2_dir}/server.key
auth:
  type: password
  password: "{hy2_pass}"
bandwidth:
  up: 100 mbps
  down: 100 mbps
masquerade:
  type: proxy
  proxy:
    url: https://www.apple.com/
    rewriteHost: true
"""
        with open(hy2_conf, "w", encoding="utf-8") as f:
            f.write(hy2_cfg)
        for fn, mode in ((f"{hy2_dir}/server.crt", 0o644), (f"{hy2_dir}/server.key", 0o600), (hy2_conf, 0o640)):
            write_owner(fn, "hysteria", "hysteria", mode)
        try:
            os.chown(hy2_dir, pwd.getpwnam("hysteria").pw_uid, grp.getgrnam("hysteria").gr_gid)
            os.chmod(hy2_dir, 0o750)
        except Exception:
            pass

        xray_unit = f"""[Unit]
Description=Xray Account {aid} ({name})
After=network.target nss-lookup.target

[Service]
User=xray
Group=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
UMask=0077
ExecStart=/usr/local/bin/xray run -config {xray_conf}
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000
RuntimeDirectory={xray_service}
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
"""
        hy2_unit = f"""[Unit]
Description=Hysteria2 Account {aid} ({name})
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria server --config {hy2_conf}
WorkingDirectory={hy2_dir}
User=hysteria
Group=hysteria
Environment=HYSTERIA_LOG_LEVEL=info
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""
        with open(f"/etc/systemd/system/{xray_service}.service", "w", encoding="utf-8") as f:
            f.write(xray_unit)
        with open(f"/etc/systemd/system/{hy2_service}.service", "w", encoding="utf-8") as f:
            f.write(hy2_unit)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", xray_service])
        run(["systemctl", "enable", "--now", hy2_service])

        account = {
            "id": aid,
            "name": name,
            "type": "sub",
            "enabled": True,
            "quota_gb": quota_gb,
            "sub_token": secrets.token_urlsafe(24),
            "tcp_port": tcp_port,
            "udp_port": udp_port,
            "xray_service": xray_service,
            "xray_config": xray_conf,
            "hy2_service": hy2_service,
            "hy2_config": hy2_conf,
            "credentials": {
                "uuid": xray_uuid,
                "reality_public_key": pub,
                "short_id": short_id,
                "hy2_password": hy2_pass,
                "sni": "www.apple.com",
                "server": "64.178.99.101",
            },
        }
        accounts.append(account)
        save_json(ACCOUNTS_FILE, data)
        state = load_json(STATE_FILE, {"accounts": {}})
        states = state.setdefault("accounts", {})
        states[aid] = {
            "cycle_start": cycle_start(datetime.now(CST), cfg).isoformat(),
            "used": 0,
            "last_counter": 0,
            "blocked": False,
        }
        save_json(STATE_FILE, state)
        return account


def delete_account(aid):
    with FileLock():
        data = load_json(ACCOUNTS_FILE, {"accounts": []})
        accounts = data.get("accounts", [])
        account = next((a for a in accounts if a["id"] == aid), None)
        if not account:
            raise ValueError("账号不存在")
        if account.get("type") == "main":
            raise ValueError("主账号不能删除")
        stop_services(account)
        for svc in (account.get("xray_service"), account.get("hy2_service")):
            if svc:
                run(["systemctl", "disable", "--now", svc])
                unit = f"/etc/systemd/system/{svc}.service"
                if os.path.exists(unit):
                    os.remove(unit)
        run(["systemctl", "daemon-reload"])
        for p in (account.get("xray_config"),):
            if p and os.path.exists(p):
                os.remove(p)
        hy2_conf = account.get("hy2_config")
        if hy2_conf and os.path.exists(hy2_conf):
            shutil.rmtree(os.path.dirname(hy2_conf), ignore_errors=True)
        remove_chain(account)
        data["accounts"] = [a for a in accounts if a["id"] != aid]
        save_json(ACCOUNTS_FILE, data)
        state = load_json(STATE_FILE, {"accounts": {}})
        state.get("accounts", {}).pop(aid, None)
        save_json(STATE_FILE, state)


def reset_account(aid):
    with FileLock():
        data = load_json(ACCOUNTS_FILE, {"accounts": []})
        account = next((a for a in data.get("accounts", []) if a["id"] == aid), None)
        if not account:
            raise ValueError("账号不存在")
        state = load_json(STATE_FILE, {"accounts": {}})
        states = state.setdefault("accounts", {})
        st = states.setdefault(aid, {})
        st["used"] = 0
        st["last_counter"] = read_counter(account)
        st["blocked"] = False
        st.setdefault("cycle_start", cycle_start(datetime.now(CST), get_cfg()).isoformat())
        save_json(STATE_FILE, state)
        if account.get("enabled", True):
            start_services(account)


def set_quota(aid, quota_gb):
    if quota_gb is not None:
        try:
            quota_gb = float(quota_gb)
        except Exception:
            raise ValueError("配额必须是数字")
        if quota_gb < 0 or quota_gb > 1024:
            raise ValueError("配额需在 0-1024 GB 之间")
    with FileLock():
        data = load_json(ACCOUNTS_FILE, {"accounts": []})
        account = next((a for a in data.get("accounts", []) if a["id"] == aid), None)
        if not account:
            raise ValueError("账号不存在")
        account["quota_gb"] = quota_gb
        state = load_json(STATE_FILE, {"accounts": {}})
        st = state.setdefault("accounts", {}).setdefault(aid, {})
        used = int(st.get("used", 0))
        if quota_gb is not None:
            qbytes = int(quota_gb * 1024 ** 3)
            if used >= qbytes:
                stop_services(account)
                st["blocked"] = True
            elif st.get("blocked") and account.get("enabled", True):
                st["blocked"] = False
                start_services(account)
        else:
            if st.get("blocked") and account.get("enabled", True):
                st["blocked"] = False
                start_services(account)
        save_json(ACCOUNTS_FILE, data)
        save_json(STATE_FILE, state)


def toggle_account(aid, enabled):
    with FileLock():
        data = load_json(ACCOUNTS_FILE, {"accounts": []})
        account = next((a for a in data.get("accounts", []) if a["id"] == aid), None)
        if not account:
            raise ValueError("账号不存在")
        account["enabled"] = bool(enabled)
        if enabled:
            state = load_json(STATE_FILE, {"accounts": {}})
            st = state.setdefault("accounts", {}).setdefault(aid, {})
            if not st.get("blocked"):
                start_services(account)
        else:
            stop_services(account)
        save_json(ACCOUNTS_FILE, data)


def account_clash_yaml(account):
    c = account.get("credentials", {})
    name = str(account.get("name", account["id"])).replace('"', "'")
    server = c.get("server", "64.178.99.101")
    sni = c.get("sni", "www.apple.com")
    return f'''mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false

dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  fallback:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query

proxies:
  - name: "{name} HY2"
    type: hysteria2
    server: {server}
    port: {account.get("udp_port")}
    password: "{c.get("hy2_password", "")}"
    sni: {sni}
    skip-cert-verify: true
    up: "50 Mbps"
    down: "100 Mbps"

  - name: "{name} Reality"
    type: vless
    server: {server}
    port: {account.get("tcp_port")}
    uuid: {c.get("uuid", "")}
    network: tcp
    udp: true
    tls: true
    flow: xtls-rprx-vision
    servername: {sni}
    client-fingerprint: chrome
    reality-opts:
      public-key: {c.get("reality_public_key", "")}
      short-id: {c.get("short_id", "")}

proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "{name} HY2"
      - "{name} Reality"
      - DIRECT

rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - MATCH,🚀 节点选择
'''


def ensure_sub_tokens():
    with FileLock():
        data = load_json(ACCOUNTS_FILE, {"accounts": []})
        changed = False
        for a in data.get("accounts", []):
            if not a.get("sub_token"):
                a["sub_token"] = secrets.token_urlsafe(24)
                changed = True
        if changed:
            save_json(ACCOUNTS_FILE, data)


def overview():
    cfg = get_cfg()
    with FileLock():
        data = load_json(ACCOUNTS_FILE, {"accounts": []})
        accounts = data.get("accounts", [])
        state = load_json(STATE_FILE, {"accounts": {}})
        states = state.get("accounts", {})
        out_accounts = []
        allocated = 0.0
        for a in accounts:
            st = states.get(a["id"], {})
            used = int(st.get("used", 0))
            qgb = a.get("quota_gb")
            if a.get("type") == "sub" and qgb is not None:
                allocated += float(qgb)
            quota_bytes = int(float(qgb) * 1024 ** 3) if qgb is not None else None
            out_accounts.append({
                "id": a["id"],
                "name": a.get("name", a["id"]),
                "type": a.get("type", "sub"),
                "enabled": bool(a.get("enabled", True)),
                "quota_gb": qgb,
                "quota_bytes": quota_bytes,
                "used": used,
                "remaining": max(0, quota_bytes - used) if quota_bytes is not None else None,
                "percent": round(min(100.0, used * 100.0 / quota_bytes), 2) if quota_bytes else 0,
                "blocked": bool(st.get("blocked", False)),
                "cycle_start": st.get("cycle_start", ""),
                "tcp_port": a.get("tcp_port"),
                "udp_port": a.get("udp_port"),
                "sub_token": a.get("sub_token", ""),
                "sub_url": (f"http://64.178.99.101:8081/sub/{a.get('sub_token')}" if a.get("sub_token") else ""),
                "services": {
                    "xray": service_active(a.get("xray_service")),
                    "hy2": service_active(a.get("hy2_service")),
                },
                "credentials": a.get("credentials", {}),
            })
    total_gb = float(cfg.get("total_quota_gb", 1024))
    official = fetch_rainyun()
    return {
        "time": datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S"),
        "total_quota_gb": total_gb,
        "allocated_gb": round(allocated, 2),
        "unallocated_gb": round(max(0.0, total_gb - allocated), 2),
        "official": official,
        "accounts": out_accounts,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "AccountAdmin/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if extra:
            for k, v in extra:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8", extra)

    def _allowed_ip(self):
        allowed = get_cfg().get("allowed_ips") or ["127.0.0.1", "::1", "64.178.99.101"]
        ip = self.client_address[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip in allowed

    def _cookie_token(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "acct_admin":
                    return v
        return None

    def _auth(self):
        return get_session(self._cookie_token())

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            return {}

    def _check_csrf(self, session):
        token = self.headers.get("X-CSRF-Token", "")
        return bool(session and token and hmac.compare_digest(token, session["csrf"]))

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        m = re.match(r"^/sub/([A-Za-z0-9_-]+)$", path)
        if m:
            token = m.group(1)
            data = load_json(ACCOUNTS_FILE, {"accounts": []})
            account = next((a for a in data.get("accounts", []) if a.get("sub_token") and hmac.compare_digest(str(a.get("sub_token")), token)), None)
            if not account or not account.get("enabled", True):
                self._send(404, "subscription not found", "text/plain; charset=utf-8")
                return
            state = load_json(STATE_FILE, {"accounts": {}})
            st = state.get("accounts", {}).get(account["id"], {})
            used = int(st.get("used", 0))
            qgb = account.get("quota_gb")
            extra = [("Profile-Update-Interval", "24")]
            if qgb is not None:
                extra.append(("Subscription-Userinfo", f"upload=0; download={used}; total={int(float(qgb) * 1024 ** 3)}"))
            yml = account_clash_yaml(account)
            self._send(200, yml, "text/yaml; charset=utf-8", extra)
            return
        if not self._allowed_ip():
            self._send(403, "Forbidden: 仅允许本机或代理出口访问", "text/plain; charset=utf-8")
            return
        if path in ("/", "/index.html"):
            html = ""
            try:
                with open(HTML_FILE, "r", encoding="utf-8") as f:
                    html = f.read()
            except Exception:
                html = "admin.html missing"
            self._send(200, html, "text/html; charset=utf-8")
            return
        if path == "/api/overview":
            session = self._auth()
            if not session:
                self._json(401, {"error": "未登录"})
                return
            data = overview()
            data["csrf"] = session["csrf"]
            self._json(200, data)
            return
        m = re.match(r"^/api/accounts/([a-zA-Z0-9_]+)/clash$", path)
        if m:
            if not self._auth():
                self._json(401, {"error": "未登录"})
                return
            aid = m.group(1)
            data = load_json(ACCOUNTS_FILE, {"accounts": []})
            account = next((a for a in data.get("accounts", []) if a["id"] == aid), None)
            if not account:
                self._json(404, {"error": "账号不存在"})
                return
            yml = account_clash_yaml(account)
            self._send(200, yml, "text/plain; charset=utf-8", [("Content-Disposition", f'attachment; filename="clash-{aid}.yaml"')])
            return
        self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self):
        if not self._allowed_ip():
            self._send(403, "Forbidden: 仅允许本机或代理出口访问", "text/plain; charset=utf-8")
            return
        path = self.path.split("?", 1)[0]
        body = self._body()
        if path == "/api/login":
            ip = self.client_address[0]
            now = time.time()
            attempts = [t for t in _login_attempts.get(ip, []) if now - t < 300]
            if len(attempts) >= 5:
                self._json(429, {"error": "尝试次数过多，请稍后再试"})
                return
            if verify_password(str(body.get("password", ""))):
                _login_attempts[ip] = []
                token, csrf = create_session()
                self._json(200, {"ok": True, "csrf": csrf}, [("Set-Cookie", f"acct_admin={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200")])
            else:
                attempts.append(now)
                _login_attempts[ip] = attempts
                self._json(401, {"error": "密码错误"})
            return
        session = self._auth()
        if not session:
            self._json(401, {"error": "未登录"})
            return
        if not self._check_csrf(session):
            self._json(403, {"error": "CSRF 校验失败"})
            return
        if path == "/api/logout":
            remove_session(self._cookie_token())
            self._json(200, {"ok": True}, [("Set-Cookie", "acct_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")])
            return
        if path == "/api/accounts/add":
            try:
                acc = create_account(body.get("name"), body.get("quota_gb"))
                self._json(200, {"ok": True, "account": acc})
            except Exception as e:
                self._json(400, {"error": str(e)})
            return
        m = re.match(r"^/api/accounts/([a-zA-Z0-9_]+)/(quota|reset|toggle|delete)$", path)
        if m:
            aid, action = m.group(1), m.group(2)
            try:
                if action == "quota":
                    set_quota(aid, body.get("quota_gb"))
                elif action == "reset":
                    reset_account(aid)
                elif action == "toggle":
                    toggle_account(aid, bool(body.get("enabled")))
                elif action == "delete":
                    delete_account(aid)
                self._json(200, {"ok": True})
            except Exception as e:
                self._json(400, {"error": str(e)})
            return
        self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ensure_sub_tokens()
    cfg = get_cfg()
    port = int(cfg.get("admin_port", 8081))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()

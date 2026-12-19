#!/usr/bin/env bash
# 自建代理栈一键部署脚本
# 组成：Xray Reality(443/TCP) + Hysteria2(8443/UDP) + 多账号流量管理(8081) + 状态页(8080)
# 适用：Debian 11/12、Ubuntu 20.04+（systemd，root 权限）
#
# 用法：sudo bash install.sh
# 可选环境变量（不填则交互询问或使用默认值）：
#   SNI              伪装域名，默认 www.apple.com
#   SERVER_ADDR      服务器公网 IP，默认自动探测
#   REGION           状态页显示的地区，默认 香港
#   ADMIN_PASSWORD   管理面板密码，留空自动生成
#   TOTAL_QUOTA_GB   套餐总流量 GB，默认 1024
#   CYCLE_DAY/HOUR/MINUTE  流量重置日/时/分，默认 1/0/0
#   RAINYUN_TOKEN    雨云 API Token（可留空，状态页将回退本地统计）
#   RAINYUN_SERVER_ID 雨云服务器 ID（可留空）
#   ASSUME_YES=1     非交互模式，全部使用默认值
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILES="$BASE_DIR/files"
ACC_DIR="/opt/accounts"
SP_DIR="/opt/statuspage"
ADMIN_PORT=8081
STATUS_PORT=8080
XRAY_PORT=443
HY2_PORT=8443

log()  { printf '\033[1;34m[部署]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[注意]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[失败]\033[0m %s\n' "$*" >&2; exit 1; }
trap 'die "第 $LINENO 行执行失败，请检查上方输出"' ERR

[ "$(id -u)" -eq 0 ] || die "请使用 root 运行：sudo bash install.sh"
[ -d "$FILES" ] || die "缺少 files 目录，请在解压后的完整目录中运行"

ask() {
  local var="$1" prompt="$2" def="${3:-}" cur val
  cur="${!var-}"
  if [ -n "$cur" ]; then
    printf -v "$var" '%s' "$cur"
    return
  fi
  if [ "${ASSUME_YES:-0}" = "1" ] || [ ! -t 0 ]; then
    val="$def"
  else
    read -rp "$prompt${def:+ [$def]}: " val || true
    val="${val:-$def}"
  fi
  printf -v "$var" '%s' "$val"
}

log "检查参数"
ask SNI "TLS 伪装域名" "www.apple.com"
ask REGION "状态页地区" "香港"
ask TOTAL_QUOTA_GB "套餐总流量 GB" "1024"
ask CYCLE_DAY "流量重置日（1-28）" "1"
ask CYCLE_HOUR "流量重置时（0-23）" "0"
ask CYCLE_MINUTE "流量重置分（0-59）" "0"
ask RAINYUN_TOKEN "雨云 API Token（可留空）" ""
ask RAINYUN_SERVER_ID "雨云服务器 ID（可留空）" ""
[[ "$SNI" =~ ^[A-Za-z0-9.-]+$ ]] || die "伪装域名格式不正确"
[[ "$CYCLE_DAY" =~ ^[0-9]+$ ]] && [ "$CYCLE_DAY" -ge 1 ] && [ "$CYCLE_DAY" -le 28 ] || die "重置日需为 1-28"

if [ -z "${SERVER_ADDR:-}" ]; then
  SERVER_ADDR="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)"
  [ -n "$SERVER_ADDR" ] || SERVER_ADDR="$(curl -4 -fsS --max-time 8 https://ifconfig.me 2>/dev/null || true)"
  [ -n "$SERVER_ADDR" ] || die "无法自动获取公网 IP，请用 SERVER_ADDR=你的IP 重新运行"
fi
[[ "$SERVER_ADDR" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "SERVER_ADDR 不是合法 IPv4：$SERVER_ADDR"
log "公网 IP：$SERVER_ADDR"

GEN_PW=0
if [ -z "${ADMIN_PASSWORD:-}" ]; then
  if [ "${ASSUME_YES:-0}" != "1" ] && [ -t 0 ]; then
    read -rs -p "管理面板密码（留空自动生成）：" ADMIN_PASSWORD || true
    echo
  fi
fi
if [ -z "${ADMIN_PASSWORD:-}" ]; then
  ADMIN_PASSWORD="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 14)"
  GEN_PW=1
fi

log "安装系统依赖"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null 2>&1 || true
apt-get install -y python3 curl ca-certificates openssl iptables tar >/dev/null

log "检查端口占用"
port_busy() { ss -lntu 2>/dev/null | grep -qE "[:.]$1[[:space:]]"; }
if [ "$(systemctl is-active xray 2>/dev/null)" != "active" ] && port_busy "$XRAY_PORT"; then
  die "端口 ${XRAY_PORT}/TCP 已被占用，请先释放"
fi
if [ "$(systemctl is-active hysteria-server 2>/dev/null)" != "active" ] && port_busy "$HY2_PORT"; then
  die "端口 ${HY2_PORT}/UDP 已被占用，请先释放"
fi
port_busy "$STATUS_PORT" && [ "$(systemctl is-active statuspage 2>/dev/null)" != "active" ] && die "端口 ${STATUS_PORT}/TCP 已被占用"
port_busy "$ADMIN_PORT" && [ "$(systemctl is-active account-admin 2>/dev/null)" != "active" ] && die "端口 ${ADMIN_PORT}/TCP 已被占用"
true

log "安装 Xray"
if command -v xray >/dev/null 2>&1; then
  log "Xray 已存在，跳过安装"
else
  bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
fi

log "安装 Hysteria2"
if command -v hysteria >/dev/null 2>&1; then
  log "Hysteria2 已存在，跳过安装"
else
  bash -c "$(curl -fsSL https://get.hy2.sh/)"
fi
getent group hysteria >/dev/null || groupadd --system hysteria
id -u hysteria >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin -g hysteria hysteria

log "生成节点凭据"
UUID="$(python3 -c 'import uuid;print(uuid.uuid4())')"
SHORT_ID="$(openssl rand -hex 8)"
HY2_PASS="$(openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 20)"
X25519_OUT="$(xray x25519)"
PRIV="$(printf '%s\n' "$X25519_OUT" | awk -F': *' '/PrivateKey/{print $2; exit}')"
PUBKEY="$(printf '%s\n' "$X25519_OUT" | awk -F': *' '/(Password|PublicKey)/{print $2; exit}')"
[ -n "$PRIV" ] && [ -n "$PUBKEY" ] || die "生成 Reality 密钥失败"

log "写入 Xray 配置"
install -d -m 755 /usr/local/etc/xray
[ -f /usr/local/etc/xray/config.json ] && cp -f /usr/local/etc/xray/config.json "/usr/local/etc/xray/config.json.bak.$(date +%s)"
cat > /usr/local/etc/xray/config.json <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": ${XRAY_PORT},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${UUID}",
            "flow": "xtls-rprx-vision",
            "email": "main@local"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "${SNI}:443",
          "xver": 0,
          "serverNames": ["${SNI}"],
          "privateKey": "${PRIV}",
          "shortIds": ["${SHORT_ID}"]
        }
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "block" }
  ]
}
EOF
chmod 644 /usr/local/etc/xray/config.json

log "生成自签证书并写入 Hysteria2 配置"
install -d -m 750 /etc/hysteria
if [ ! -f /etc/hysteria/server.crt ] || [ ! -f /etc/hysteria/server.key ]; then
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout /etc/hysteria/server.key -out /etc/hysteria/server.crt \
    -days 3650 -subj "/CN=${SNI}" >/dev/null 2>&1 \
  || openssl req -x509 -nodes -newkey rsa:2048 \
    -keyout /etc/hysteria/server.key -out /etc/hysteria/server.crt \
    -days 3650 -subj "/CN=${SNI}" >/dev/null 2>&1
fi
[ -f /etc/hysteria/server.crt ] || die "自签证书生成失败"
[ -f /etc/hysteria/config.yaml ] && cp -f /etc/hysteria/config.yaml "/etc/hysteria/config.yaml.bak.$(date +%s)"
cat > /etc/hysteria/config.yaml <<EOF
listen: :${HY2_PORT}
tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key
auth:
  type: password
  password: "${HY2_PASS}"
bandwidth:
  up: 200 mbps
  down: 200 mbps
masquerade:
  type: proxy
  proxy:
    url: https://${SNI}/
    rewriteHost: true
EOF
chmod 600 /etc/hysteria/server.key
chmod 644 /etc/hysteria/server.crt
chmod 640 /etc/hysteria/config.yaml
chown -R hysteria:hysteria /etc/hysteria

log "部署账号管理与状态页"
install -d -m 755 "$ACC_DIR" "$SP_DIR"
if [ -f "$ACC_DIR/accounts.json" ]; then
  cp -f "$ACC_DIR/accounts.json" "$ACC_DIR/accounts.json.bak.$(date +%s)"
  warn "已备份原有 accounts.json（本次会重建主账号配置）"
fi
install -m 755 "$FILES/accounts/admin_server.py" "$ACC_DIR/admin_server.py"
install -m 755 "$FILES/accounts/tracker.py" "$ACC_DIR/tracker.py"
install -m 644 "$FILES/accounts/admin.html" "$ACC_DIR/admin.html"
install -m 755 "$FILES/statuspage/server.py" "$SP_DIR/server.py"
install -m 644 "$FILES/statuspage/index.html" "$SP_DIR/index.html"

# 把脚本内写死的示例服务器地址/伪装域名替换为本次部署参数
sed -i "s|64\.178\.99\.101|${SERVER_ADDR}|g" "$ACC_DIR/admin_server.py" "$ACC_DIR/admin.html"
sed -i "s|www\.apple\.com|${SNI}|g" "$ACC_DIR/admin_server.py"
sed -i "s|const REGION = '香港';|const REGION = '${REGION}';|" "$SP_DIR/index.html"

export SERVER_ADDR SNI UUID PRIV PUBKEY SHORT_ID HY2_PASS ADMIN_PASSWORD \
       TOTAL_QUOTA_GB CYCLE_DAY CYCLE_HOUR CYCLE_MINUTE RAINYUN_TOKEN RAINYUN_SERVER_ID
python3 - <<'PY'
import hashlib, json, os, secrets
from datetime import datetime, timedelta, timezone

CST = timezone(timedelta(hours=8))
ACC = "/opt/accounts"
SP = "/opt/statuspage"
os.makedirs(ACC, exist_ok=True)
os.makedirs(SP, exist_ok=True)

now = datetime.now(CST)
day = max(1, min(int(os.environ["CYCLE_DAY"]), 28))
hour = int(os.environ["CYCLE_HOUR"])
minute = int(os.environ["CYCLE_MINUTE"])
cand = now.replace(day=day, hour=hour, minute=minute, second=0, microsecond=0)
if cand > now:
    y, m = cand.year, cand.month - 1
    if m < 1:
        y, m = y - 1, 12
    cand = cand.replace(year=y, month=m)
cycle_start = cand.isoformat()

server = os.environ["SERVER_ADDR"]
accounts = {"accounts": [{
    "id": "main",
    "name": "主账号",
    "type": "main",
    "enabled": True,
    "quota_gb": None,
    "sub_token": secrets.token_urlsafe(24),
    "tcp_port": 443,
    "udp_port": 8443,
    "xray_service": "xray",
    "xray_config": "/usr/local/etc/xray/config.json",
    "hy2_service": "hysteria-server",
    "hy2_config": "/etc/hysteria/config.yaml",
    "credentials": {
        "uuid": os.environ["UUID"],
        "reality_public_key": os.environ["PUBKEY"],
        "short_id": os.environ["SHORT_ID"],
        "hy2_password": os.environ["HY2_PASS"],
        "sni": os.environ["SNI"],
        "server": server,
    },
}]}
state = {"accounts": {"main": {"cycle_start": cycle_start, "used": 0, "last_counter": 0, "blocked": False}}}
cfg = {
    "admin_port": 8081,
    "total_quota_gb": float(os.environ["TOTAL_QUOTA_GB"]),
    "allowed_ips": ["127.0.0.1", "::1", server],
    "cycle": {"day": day, "hour": hour, "minute": minute},
}
salt = secrets.token_bytes(16)
auth = {
    "salt": salt.hex(),
    "hash": hashlib.pbkdf2_hmac("sha256", os.environ["ADMIN_PASSWORD"].encode(), salt, 200000).hex(),
    "iterations": 200000,
}
sid = os.environ.get("RAINYUN_SERVER_ID") or ""
sp = {
    "rainyun_token": os.environ.get("RAINYUN_TOKEN") or "",
    "server_id": int(sid) if sid.isdigit() else 0,
    "allowed_ips": ["127.0.0.1", "::1", server],
}

def dump(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)

dump(os.path.join(ACC, "accounts.json"), accounts)
dump(os.path.join(ACC, "state.json"), state)
dump(os.path.join(ACC, "config.json"), cfg)
dump(os.path.join(ACC, "auth.json"), auth)
dump(os.path.join(SP, "config.json"), sp)
print("BOOTSTRAP_OK")
PY

log "安装 systemd 服务"
install -m 644 "$FILES/systemd/account-admin.service" /etc/systemd/system/account-admin.service
install -m 644 "$FILES/systemd/account-tracker.service" /etc/systemd/system/account-tracker.service
install -m 644 "$FILES/systemd/statuspage.service" /etc/systemd/system/statuspage.service
systemctl daemon-reload
systemctl enable xray >/dev/null 2>&1 || true
systemctl enable hysteria-server >/dev/null 2>&1 || true
systemctl restart xray
systemctl restart hysteria-server
systemctl enable --now account-tracker account-admin statuspage >/dev/null 2>&1
systemctl restart account-tracker account-admin statuspage

log "启用 BBR 与转发参数"
cat > /etc/sysctl.d/99-proxy-stack.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.ip_forward=1
EOF
sysctl --system >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  log "检测到 ufw 已启用，放行所需端口"
  ufw allow "${XRAY_PORT}/tcp" >/dev/null 2>&1 || true
  ufw allow "${HY2_PORT}/udp" >/dev/null 2>&1 || true
  ufw allow "${STATUS_PORT}/tcp" >/dev/null 2>&1 || true
  ufw allow "${ADMIN_PORT}/tcp" >/dev/null 2>&1 || true
fi

sleep 2
FAILED=0
for svc in xray hysteria-server account-tracker account-admin statuspage; do
  if [ "$(systemctl is-active "$svc" 2>/dev/null)" != "active" ]; then
    warn "服务 $svc 未处于运行状态，请执行：systemctl status $svc -l"
    FAILED=1
  fi
done

SUB_TOKEN="$(python3 -c "import json;print(json.load(open('/opt/accounts/accounts.json'))['accounts'][0]['sub_token'])")"

cat <<EOF

============================================================
部署完成
------------------------------------------------------------
节点：${SERVER_ADDR}
  Reality : ${XRAY_PORT}/TCP   伪装域名 ${SNI}
  Hysteria2: ${HY2_PORT}/UDP   密码 ${HY2_PASS}

状态页：http://${SERVER_ADDR}:${STATUS_PORT}/   （仅白名单 IP/经代理访问）
管理台：http://${SERVER_ADDR}:${ADMIN_PORT}/   （仅白名单 IP/经代理访问）
管理密码：${ADMIN_PASSWORD}$([ "$GEN_PW" = "1" ] && echo "（自动生成，请妥善保存）")

主账号订阅：
  http://${SERVER_ADDR}:${ADMIN_PORT}/sub/${SUB_TOKEN}

说明：
  1. 管理台可创建子账号，自动分配端口、凭据和订阅链接，超配额自动停用。
  2. 若云厂商有安全组，请放行 ${XRAY_PORT}/TCP、${HY2_PORT}/UDP。
  3. 需要修改白名单 IP 时编辑 ${ACC_DIR}/config.json 与 ${SP_DIR}/config.json 后重启对应服务。
============================================================
EOF
[ "$FAILED" = "0" ] || exit 1

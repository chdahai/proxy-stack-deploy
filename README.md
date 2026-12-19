# proxy-stack-deploy

自建代理服务一键部署包：**Xray Reality + Hysteria2 + 多账号流量管理 + 状态监控页**。

面向 Debian / Ubuntu 服务器，一条命令完成安装、生成凭据、启动服务并输出订阅链接。

## 功能

- **双协议节点**：Xray Reality（443/TCP）+ Hysteria2（8443/UDP），共用同一套访问凭据
- **多账号管理**：在网页后台创建子账号，自动分配独立端口、UUID、Reality 密钥和 Hysteria2 密码
- **流量配额**：基于 iptables 按账号统计上下行流量，超出配额自动停用对应服务，下个周期自动恢复
- **订阅链接**：每个账号生成免登录订阅地址，Clash Verge 可直接远程更新，支持 `Subscription-Userinfo` 显示用量
- **状态页**：CPU / 内存 / 磁盘 / 流量 / 节点服务状态 / 外网连通性，可对接雨云 API，未配置时回退本机网卡统计
- **访问控制**：状态页与管理后台默认仅允许本机或白名单 IP（经代理出口）访问，登录使用 PBKDF2 密码 + CSRF 校验

## 目录结构

```text
.
├── install.sh                 # 一键安装脚本
├── files/
│   ├── accounts/              # 账号管理后台
│   │   ├── admin_server.py    # HTTP 服务（8081）
│   │   ├── tracker.py         # 流量统计与配额控制
│   │   └── admin.html         # 管理界面
│   ├── statuspage/            # 状态页（8080）
│   │   ├── server.py
│   │   └── index.html
│   └── systemd/               # 三个服务的 systemd 单元
└── dist/                      # 发布压缩包（与 Release 附件一致）
```

## 环境要求

- Debian 11/12 或 Ubuntu 20.04+，使用 systemd
- root 权限
- 可访问 `github.com`（下载 Xray）与 `get.hy2.sh`（下载 Hysteria2）
- 云厂商安全组放行 `443/TCP`、`8443/UDP`

## 快速开始

### 方式一：下载 Release 包（推荐）

```bash
curl -LO https://github.com/chdahai/proxy-stack-deploy/releases/download/v1.0.0/proxy-stack-deploy.tar.gz
tar -xzf proxy-stack-deploy.tar.gz
cd proxy-stack-deploy
sudo bash install.sh
```

### 方式二：从仓库获取

```bash
git clone https://github.com/chdahai/proxy-stack-deploy.git
cd proxy-stack-deploy
sudo bash install.sh
```

安装过程会依次询问：

1. TLS 伪装域名（默认 `www.apple.com`）
2. 状态页地区（默认 `香港`）
3. 套餐总流量 GB（默认 `1024`）
4. 流量重置日 / 时 / 分（默认 `1 / 0 / 0`）
5. 雨云 API Token 与服务器 ID（可留空）
6. 管理面板密码（留空自动生成）

完成后终端会打印状态页地址、管理台地址、主账号订阅链接和节点凭据。

### 非交互部署

```bash
sudo SNI=www.apple.com \
     ADMIN_PASSWORD='你的密码' \
     TOTAL_QUOTA_GB=1024 \
     RAINYUN_TOKEN='' \
     RAINYUN_SERVER_ID='' \
     ASSUME_YES=1 \
     bash install.sh
```

## 可用环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `SNI` | Reality 伪装域名 | `www.apple.com` |
| `SERVER_ADDR` | 服务器公网 IP | 自动探测 |
| `REGION` | 状态页显示地区 | `香港` |
| `ADMIN_PASSWORD` | 管理面板密码 | 自动生成 |
| `TOTAL_QUOTA_GB` | 套餐总流量 | `1024` |
| `CYCLE_DAY` / `CYCLE_HOUR` / `CYCLE_MINUTE` | 流量重置时间 | `1 / 0 / 0` |
| `RAINYUN_TOKEN` | 雨云 API Token | 空 |
| `RAINYUN_SERVER_ID` | 雨云服务器 ID | 空 |
| `ASSUME_YES` | 设为 `1` 时全用默认值 | 未设置 |

## 部署后的服务

| 服务 | 端口 | 说明 |
| --- | --- | --- |
| `xray` | 443/TCP | 主账号 Reality |
| `hysteria-server` | 8443/UDP | 主账号 Hysteria2 |
| `statuspage` | 8080/TCP | 状态监控页 |
| `account-admin` | 8081/TCP | 账号管理后台与订阅端点 |
| `account-tracker` | - | 每 15 秒统计流量、执行配额 |

创建的子账号会额外生成 `xray-subN`、`hysteria-subN` 服务及对应配置。

## 使用说明

- 管理台地址：`http://服务器IP:8081/`，默认仅白名单 IP 可访问，登录后可新建子账号、修改配额、启停账号
- 订阅地址：`http://服务器IP:8081/sub/<token>`，仅凭 token 访问，账号停用或删除后立即失效
- 状态页地址：`http://服务器IP:8080/`，同样受白名单限制
- 白名单修改：编辑 `/opt/accounts/config.json` 与 `/opt/statuspage/config.json` 中的 `allowed_ips`，重启对应服务

## 安全说明

- 安装包内不含任何真实凭据，所有密钥、密码、订阅 token 都在部署时随机生成
- 订阅链接本身即访问凭据，请勿公开分享
- 管理面板使用 PBKDF2-SHA256（20 万次迭代）存储密码，Cookie 为 HttpOnly + SameSite=Strict，写操作需 CSRF Token
- 建议为公网设备额外配置防火墙，限制 8080/8081 仅必要时开放

## 常见问题

**端口被占用导致安装中断**：脚本会在安装前检查 443、8443、8080、8081，请先停止占用进程或修改脚本顶部端口常量。

**状态页没有官方流量数据**：未填写 `RAINYUN_TOKEN` 时会显示本机网卡统计，流量口径与云厂商账单可能不同。

**子账号无法连接**：确认对应 `xray-subN` / `hysteria-subN` 服务为 active，且安全组已放行分配的端口。

**重复执行安装脚本**：会备份现有 `accounts.json` 与节点配置，但会重建主账号凭据，旧订阅链接将失效。

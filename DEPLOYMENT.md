# Deployment Guide — Ubuntu (中文 / English)

> **Scope:** this guide deploys a **test/staging** instance of smartLease on Ubuntu (PostgreSQL 16 + `api` + `worker` + optional `nodeagent`).
> Before exposing a public production service, complete the launch gate and owner decisions listed in [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) §12 and §9, and read the production limitations in section 12 below.
>
> 本文档同样适用于 **Ubuntu 测试机/预发环境**。正式公网发布前必须完成 [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) §12 与 §9 的 owner 决策和 launch gate，并阅读第 12 节的已知限制。

---

# 中文

## 1. 目标架构

| 进程 | 作用 | 是否必需 |
|---|---|---|
| PostgreSQL 16 | 唯一状态存储（账本、租约、钱包、事件等） | 必需 |
| `api` | REST `/v1/*`、审批页面 `/link`、`/confirm/{id}`，出租方控制台 `/owner`、管理员控制台 `/admin`，可选 mTLS 节点控制通道 `/node/v1/*` | 必需 |
| `worker` | 计费、用量入账、续租、租约定时器、套餐到期退款与吞吐保障、出租方日历/信誉/节点退役、SLA、webhook、GC、账本校验等后台任务（基于 advisory lock，可多实例） | 必需 |
| Nginx（或 Caddy） | TLS 终止，反向代理到 `api`，SSE 不缓冲 | 推荐（公网/浏览器 passkey 必需 HTTPS） |
| `nodeagent` | GPU 节点数据面（可选）：mTLS 控制通道、vLLM supervisor、网关、frpc 隧道 | 仅在需要真实部署租约时 |
| `frps` | 区域内 SNI 透传隧道服务器 | 仅 `NODE_MODE=real` 时；当前仓库只提供 **dev-only** 配置 |
| `butler` / `mcp` | 在客户端机器或测试机上使用，不是服务端常驻进程 | 用于绑定/测试 |

## 2. 前置准备

以 Ubuntu 22.04/24.04 为例（需要 `sudo`）：

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates build-essential openssl nginx postgresql postgresql-client

# 确认 PostgreSQL 主版本为 16（Ubuntu 24.04 自带 16；22.04 自带 14）
psql --version

# 仅当版本低于 16 时：通过 PGDG 仓库安装，并确认 16 使用的端口（pg_lsclusters）
# sudo apt-get install -y postgresql-common
# sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
# sudo apt-get install -y postgresql-16
```

安装 Go（`go.mod` 要求 Go `1.26.12`，arm64 机器请替换为 `linux-arm64` 包）：

```bash
GO_VERSION=1.26.12
curl -LO "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf "go${GO_VERSION}.linux-amd64.tar.gz"
echo 'export PATH=/usr/local/go/bin:$PATH' | sudo tee /etc/profile.d/go.sh
export PATH=/usr/local/go/bin:$PATH
go version
```

创建运行用户和目录（`/opt/compute-lease` 不含密钥，需要 `0755`，否则普通 sudo 用户无法进入源码目录或运行 `goose`/`butler`）：

> 产品已更名为 smartLease，但内部名称（`compute-lease` 目录与服务名、`compute_lease` 数据库、Go module 路径）保持不变，请勿自行改名。

```bash
sudo useradd --system --create-home --home-dir /var/lib/compute-lease --shell /usr/sbin/nologin lease
sudo install -d -o lease -g lease -m 0755 /opt/compute-lease /opt/compute-lease/bin
sudo install -d -o lease -g lease -m 0750 /var/lib/compute-lease
sudo install -d -o root -g root -m 0755 /etc/compute-lease
sudo install -d -o lease -g lease -m 0700 /etc/compute-lease/keys
```

获取源码并构建二进制（将 `<repo-url>` 换成仓库地址，或先把代码复制到服务器）：

```bash
sudo git clone <repo-url> /opt/compute-lease/src
sudo chown -R lease:lease /opt/compute-lease/src
cd /opt/compute-lease/src

export PATH=/usr/local/go/bin:$PATH
for c in api worker butler nodeagent mcp; do
  sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease go build -trimpath -o "/opt/compute-lease/bin/$c" "./cmd/$c"
done

# goose 迁移工具（固定版本见 Makefile）
sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease GOBIN=/opt/compute-lease/bin \
  go install github.com/pressly/goose/v3/cmd/goose@v3.30.2
/opt/compute-lease/bin/goose -version
```

## 3. PostgreSQL 准备

### 3.1 创建 owner 角色和数据库

迁移使用独立的 **owner 角色**；`api`/`worker` 运行时使用权限受限的 **runtime 角色**（审计 M6）。

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE lease_owner LOGIN PASSWORD '<owner-strong-password>';
CREATE ROLE lease_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE DATABASE compute_lease OWNER lease_owner;
SQL
```

> `lease_app` 必须在这里由超级用户预先创建。`lease_owner` 没有 `CREATEROLE` 权限，如果该角色不存在，迁移 `0018_ledger_roles.sql` 会报 `permission denied to create role`，迁移停在 17。遇到此错误时，创建该角色后重新执行 `up` 即可。

> 测试机如 PostgreSQL 监听远程地址，请配置 `pg_hba.conf` 与 `listen_addresses`，生产/预发使用 TLS（`sslmode=require` 或 `verify-full`），不要把 5432 暴露公网。

### 3.2 以 owner 角色执行迁移

```bash
export DATABASE_OWNER_URL='postgres://lease_owner:<owner-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require'

/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status
```

> **执行迁移 `0045_wallet_statement.sql`（`wallet_topups`/开户行）前必须先停止 `api` 和 `worker`。** 该迁移会锁定 `wallets` 与 `ledger_entries`，并把每个钱包余额快照为一条 opening 记录。此后任何人不得手工修改 `wallets.balance`：所有余额变动都必须经过应用写入对应的 ledger 记录 / `wallet_topups` 行（余额对不上时账单页会拒绝显示）。

当前源码的最新迁移是 `0045_wallet_statement.sql`，`status` 应显示所有文件均已应用。以后新增的迁移同样用 `up` 执行。

### 3.3 创建 runtime 登录角色并授权

迁移 `0018_ledger_roles.sql` 会为 `NOLOGIN` 组角色 `lease_app` 授权（业务表可读写，`ledger_entries` 仅 `SELECT, INSERT`）。为 `api`/`worker` 创建登录角色并加入该组；同时补上 `audit_log`/`events`/`lessor_reputation_events` 的 `bigserial` 序列权限（迁移不包含这些授权）：

```bash
sudo -u postgres psql -d compute_lease <<'SQL'
CREATE ROLE lease_runtime LOGIN PASSWORD '<runtime-strong-password>';
GRANT lease_app TO lease_runtime;
SQL

# 以迁移 owner 角色（或超级用户）执行：序列 USAGE/SELECT 权限
psql "$DATABASE_OWNER_URL" <<'SQL'
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lease_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO lease_app;
SQL
```

运行 `api`/`worker` 时使用：

```text
postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
```

## 4. 密钥与配置

### 4.1 平台签名密钥

当前版本只有文件型 `FileSigner`（**仅限开发/测试**，生产需要 KMS/HSM，见 `IMPLEMENTATION.md` §12.2）。它会校验文件必须是普通文件、权限恰好 `0600`、内容为单个 Ed25519 PKCS#8 `PRIVATE KEY` PEM 块。

```bash
sudo -u lease openssl genpkey -algorithm ED25519 \
  -out /etc/compute-lease/keys/platform-signing-key.pem
sudo chmod 600 /etc/compute-lease/keys/platform-signing-key.pem
sudo chown lease:lease /etc/compute-lease/keys/platform-signing-key.pem
ls -l /etc/compute-lease/keys/platform-signing-key.pem   # 必须是 -rw-------
```

- 不要丢失或随意替换该密钥（它代表平台 lessor 签名身份）。
- 不要把该文件提交到仓库。
- `worker` 也需要读取**同一个**密钥（见 4.4）；如果 `worker` 在另一台机器上，请通过安全通道复制过去。

### 4.2 会话密钥

```bash
openssl rand -hex 32
# 将输出写入 /etc/compute-lease/api.env 的 SESSION_SECRET（至少 32 字节）
```

### 4.3 API 环境文件

创建 `/etc/compute-lease/api.env`（权限 `0600 root:root`）：

```bash
sudo tee /etc/compute-lease/api.env >/dev/null <<'EOF'
DATABASE_URL=postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
APP_BASE_URL=https://lease.example.com
PUBLIC_API_HOST=lease.example.com
SESSION_SECRET=<openssl-rand-hex-32>
PLATFORM_SIGNING_KEY_FILE=/etc/compute-lease/keys/platform-signing-key.pem
WEBHOOK_SECRET_KEY_FILE=/etc/compute-lease/keys/webhook-secret-keys.json
ADDR=127.0.0.1:8080
SECURE_COOKIES=true

# 可选：测试机启用 dev Fake 支付通道（生产严禁开启）
# DEV_FAKE_PAYMENTS=true

# 可选：如果审批页面与 API 使用不同主机名
# APP_BASE_URL=https://app.example.com
# PUBLIC_API_HOST=api.example.com
# WEBAUTHN_RPID=app.example.com
# WEBAUTHN_ORIGINS=https://app.example.com

# 可选：启用 mTLS 节点控制通道（第 8 节）
# NODE_CONTROL_ADDR=0.0.0.0:9443
# NODE_CONTROL_TLS_CERT_FILE=/etc/compute-lease/keys/node-control-server.crt
# NODE_CONTROL_TLS_KEY_FILE=/etc/compute-lease/keys/node-control-server.key
# NODE_CONTROL_CLIENT_CA_FILE=/etc/compute-lease/keys/node-ca.crt

# 可选：业务参数（以下为默认值）
# LEASE_MIN_SLOT_HOURS=4
# NODE_RETIREMENT_NOTICE_DAYS=30
# OWNER_REVENUE_SHARE_BPS=7000
# ROUTER_BEST_VALUE_WEIGHTS=0.40,0.35,0.15,0.10
# BENCHMARK_FRESHNESS_DAYS=90
# MARKET_DATA_MAX_AGE_DAYS=90
EOF
sudo chown root:root /etc/compute-lease/api.env
sudo chmod 600 /etc/compute-lease/api.env
```

关键变量说明：

| 变量 | 说明 |
|---|---|
| `APP_BASE_URL` | 对外 HTTPS 基址，用于生成 `/link`、`/confirm` 链接、WebAuthn RP 默认值和签名 host 默认值 |
| `PUBLIC_API_HOST` | 签名 v2 绑定的公开 API 主机（`host` 或 `host:port`，**不带 scheme/path**）；默认取 `APP_BASE_URL` 主机 |
| `WEBAUTHN_RPID` / `WEBAUTHN_ORIGINS` | 默认由 `APP_BASE_URL` 推导；分离主机部署时按浏览器实际访问的审批页面域名设置 |
| `SECURE_COOKIES` | 默认 `true`；只有本机纯 HTTP 调试才设为 `false` |
| `SESSION_SECRET` | 至少 32 字节 |
| `PLATFORM_SIGNING_KEY_FILE` | Ed25519 PKCS#8 PEM，权限必须是 `0600` |
| `DEV_FAKE_PAYMENTS` | 仅测试机可为 `true`；生产不要设置 |
| `DEV_EPHEMERAL_PLATFORM_SIGNER` | 仅开发临时密钥用；已有 key file 时不要设置 |
| `ADDR` | 默认 `:8080`；放在反向代理后建议 `127.0.0.1:8080` |
| `LEASE_MIN_SLOT_HOURS` | 短时段整机租用的最短小时数，正整数，默认 `4` |
| `NODE_RETIREMENT_NOTICE_DAYS` | 节点退役通知期（天），正整数，默认 `30`；`api` 与 `worker` 保持一致 |
| `OWNER_REVENUE_SHARE_BPS` | 出租方收入分成，基点 `0`–`10000`，默认 `7000`（70%）；`api` 与 `worker` **必须**一致，两者都会结算收入 |
| `ROUTER_BEST_VALUE_WEIGHTS` | `best_value` 路由策略权重，依次为价格、解码速度、信誉、在线率；4 个非负小数，总和必须恰好为 1 |
| `BENCHMARK_FRESHNESS_DAYS` | 路由可使用的基准测试最长天数，默认 `90` |
| `MARKET_DATA_MAX_AGE_DAYS` | 成本对比报告可引用的市场参考价最长天数，默认 `90` |

> 注意：URL 中的密码需要 URL 编码；命令里的 `<...>` 全部替换为真实值。

### 4.4 Worker 环境文件

创建 `/etc/compute-lease/worker.env`（权限 `0600 root:root`）：

```bash
sudo tee /etc/compute-lease/worker.env >/dev/null <<'EOF'
DATABASE_URL=postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
APP_BASE_URL=https://lease.example.com
ENDPOINT_DOMAIN=ep.ql.example
PLATFORM_SIGNING_KEY_FILE=/etc/compute-lease/keys/platform-signing-key.pem
WEBHOOK_SECRET_KEY_FILE=/etc/compute-lease/keys/webhook-secret-keys.json

# 可选：任务周期（Go duration，必须为正数）
# BILLING_INTERVAL=5m
# USAGE_INTERVAL=1m
# RENEWAL_INTERVAL=5m
# LEASE_TIMER_INTERVAL=1m
# EVENTS_RETENTION_INTERVAL=1h
# WEBHOOK_INTERVAL=5s
# SLA_PROBE_INTERVAL=1m
# SLA_SETTLE_INTERVAL=1m
# MIGRATION_OFFER_INTERVAL=1m
# GC_INTERVAL=1h
# LEDGER_VERIFY_INTERVAL=1h
# PLAN_EXPIRE_INTERVAL=5m
# PLAN_GUARANTEE_INTERVAL=5m
# CALENDAR_DRAIN_INTERVAL=1m
# CALENDAR_DRAIN_LEAD=15m
# LESSOR_REPUTATION_INTERVAL=15m
# NODE_RETIRE_INTERVAL=5m

# 可选：业务参数，必须与 api.env 一致
# NODE_RETIREMENT_NOTICE_DAYS=30
# OWNER_REVENUE_SHARE_BPS=7000

# 可选：导入市场参考价（默认 off；目前只导入内置示例数据，不联网）
# MARKETDATA_IMPORT=on
# MARKETDATA_IMPORT_INTERVAL=1h
EOF
sudo chown root:root /etc/compute-lease/worker.env
sudo chmod 600 /etc/compute-lease/worker.env
```

> **`PLATFORM_SIGNING_KEY_FILE` 必须与 `api` 使用同一个密钥。** 缺少它时 `worker` 仍能启动，但按量（flow）和套餐（plan）合约的用量无法入账；这些批次会保持待处理，补上密钥并重启后再入账。
>
> 内置市场参考价只覆盖 `cn-gd`，开启 `MARKETDATA_IMPORT` 前需先按第 7 节写入该区域。

> 当前 `api` 计算 endpoint URL 时默认使用内置域名 `ep.ql.example`（尚未通过 env 配置，见 `IMPLEMENTATION.md` §12.1）；测试机请保持 `ENDPOINT_DOMAIN=ep.ql.example` 与之一致，除非你同步修改代码。

## 5. systemd 服务

创建 `/etc/systemd/system/compute-lease-api.service`：

```ini
[Unit]
Description=smartLease API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lease
Group=lease
WorkingDirectory=/var/lib/compute-lease
EnvironmentFile=/etc/compute-lease/api.env
ExecStart=/opt/compute-lease/bin/api
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

创建 `/etc/systemd/system/compute-lease-worker.service`：

```ini
[Unit]
Description=smartLease Worker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lease
Group=lease
WorkingDirectory=/var/lib/compute-lease
EnvironmentFile=/etc/compute-lease/worker.env
ExecStart=/opt/compute-lease/bin/worker
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

启用并启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now compute-lease-api compute-lease-worker
sudo systemctl status compute-lease-api compute-lease-worker --no-pager
```

查看日志（日志经过 secret 脱敏）：

```bash
journalctl -u compute-lease-api -f
journalctl -u compute-lease-worker -f
```

> 如果 API 与 worker 跑在同一台机器且使用本地 PostgreSQL，可把 `After=network-online.target` 改为 `After=network-online.target postgresql.service`。

## 6. 反向代理与 HTTPS（Nginx）

WebAuthn/passkey 需要安全上下文：**浏览器必须通过 HTTPS 域名访问**（`https://localhost` 也允许；普通远程 HTTP IP 不行）。测试机可以用 Let's Encrypt 证书或受信任的内部 CA。

`/etc/nginx/sites-available/compute-lease` 示例（单主机名同时提供 `/v1` API 和 `/link`、`/confirm` 审批页）：

```nginx
server {
    listen 80;
    server_name lease.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name lease.example.com;

    ssl_certificate     /etc/letsencrypt/live/lease.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/lease.example.com/privkey.pem;

    client_max_body_size 2m;

    # SSE 流：关闭缓冲，延长读超时
    location = /v1/events/stream {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
```

启用并检查：

```bash
sudo ln -s /etc/nginx/sites-available/compute-lease /etc/nginx/sites-enabled/compute-lease
sudo nginx -t
sudo systemctl reload nginx
```

防火墙建议：

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
# 不要对外开放 5432；节点控制端口（如 9443）只允许节点网段
# sudo ufw allow from <node-cidr> to any port 9443 proto tcp
```

> 如果审批页面与 API 分域名（例如 `app.example.com` 和 `api.example.com`），把两个 `server_name` 都反向代理到同一个 `127.0.0.1:8080`，并设置 `APP_BASE_URL=https://app.example.com`、`PUBLIC_API_HOST=api.example.com`、`WEBAUTHN_RPID=app.example.com`、`WEBAUTHN_ORIGINS=https://app.example.com`。

## 7. 初始化区域、用户、钱包并绑定第一个 Agent

迁移不会自动写入区域/用户/钱包（当前版本也没有注册/钱包开通页面）。测试机按下面步骤初始化。

先写入你使用的区域（只能使用下表中的区域，各列必须与代码内置目录一致）：

| id | currency | timezone | jurisdiction |
|---|---|---|---|
| `cn-gd` | `CNY` | `Asia/Shanghai` | `CN` |
| `cn-bj` | `CNY` | `Asia/Shanghai` | `CN` |
| `us-east` | `USD` | `America/New_York` | `US` |
| `us-west` | `USD` | `America/Los_Angeles` | `US` |
| `sg` | `SGD` | `Asia/Singapore` | `SG` |

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true)
ON CONFLICT (id) DO NOTHING;
SQL
```

在测试机或自己的机器上绑定 agent（`butler` 和 `mcp` 共用同一用户的凭据存储，默认使用 OS keychain；无 keychain 的服务器可设置 `BUTLER_KEYCHAIN=file` 使用 0600 文件）：

```bash
export BUTLER_API_URL='https://lease.example.com'
/opt/compute-lease/bin/butler auth login --name "test-agent"
```

首次在全新数据库上绑定：

1. 打开输出里的 `verification_uri`（`https://lease.example.com/link`），输入 `user_code`，注册一个 passkey。此步骤会在 `users` 表创建一条用户记录。
2. 因为还没有钱包，审批页暂时无法完成；先查出刚创建的用户并插入测试钱包（给测试余额 100.00 CNY）：

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
SELECT id, created_at FROM users ORDER BY created_at DESC LIMIT 1;

INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
VALUES ('w_test', '<上一步查到的-user-id>', 'cn-gd', 'CNY', 100.00, 0);
SQL
```

3. 回到 `/link` 用刚注册的 passkey 登录并完成审批（如绑定码过期，重新执行 `butler auth login`）。
4. 验证绑定结果：

```bash
/opt/compute-lease/bin/butler auth whoami
/opt/compute-lease/bin/butler wallet get
/opt/compute-lease/bin/butler catalog models --region cn-gd
```

如果测试机 API 设置了 `DEV_FAKE_PAYMENTS=true`，还可以测试 dev Fake 充值：

```bash
/opt/compute-lease/bin/butler wallet topup --amount 50
```

> 真实支付通道尚未实现；未开启 `DEV_FAKE_PAYMENTS` 时充值返回 `403 HUMAN_APPROVAL_REQUIRED`。测试环境也可以直接用 SQL 给钱包充值/设置余额。

如需使用管理员控制台 `/admin`（拒绝出租方申请、暂停出租方、缩短退役通知期、记录争议），目前只能用 SQL 授予 `admin` 角色：

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO user_roles (user_id, role, granted_at)
VALUES ('<user-id>', 'admin', now())
ON CONFLICT DO NOTHING;
SQL
```

该用户先在 `/link` 用 passkey 登录，再打开 `/admin`。未登录返回 401，没有该角色返回 403。

## 8. （可选）部署 nodeagent 与 mTLS 节点控制通道

只需要真实部署租约/运行推理时才需要。节点控制通道使用 TLS 1.3 + mTLS，节点身份由客户端证书 SHA-256 指纹决定。

### 8.1 生成节点控制 PKI

```bash
sudo -u lease bash -c '
cd /etc/compute-lease/keys
openssl genrsa -out node-ca.key 4096
openssl req -x509 -new -nodes -key node-ca.key -sha256 -days 3650 \
  -subj "/CN=compute-lease-node-ca" -out node-ca.crt

# API 节点控制服务端证书（SAN 必须匹配 nodeagent 的 NODE_SERVER_NAME / URL 主机名）
openssl genrsa -out node-control-server.key 2048
openssl req -new -key node-control-server.key -subj "/CN=api.internal" -out node-control-server.csr
printf "subjectAltName=DNS:api.internal\nextendedKeyUsage=serverAuth\n" > server.ext
openssl x509 -req -in node-control-server.csr -CA node-ca.crt -CAkey node-ca.key -CAcreateserial \
  -out node-control-server.crt -days 365 -sha256 -extfile server.ext

# 节点客户端证书
openssl genrsa -out nd_test_1.key 2048
openssl req -new -key nd_test_1.key -subj "/CN=nd_test_1" -out nd_test_1.csr
printf "extendedKeyUsage=clientAuth\n" > client.ext
openssl x509 -req -in nd_test_1.csr -CA node-ca.crt -CAkey node-ca.key -CAcreateserial \
  -out nd_test_1.crt -days 365 -sha256 -extfile client.ext
openssl x509 -in nd_test_1.crt -outform DER | openssl dgst -sha256
chmod 600 *.key
'
```

记下最后一条命令输出哈希，前缀加 `sha256:`（小写）作为 `cert_fp`。

### 8.2 启用 API 节点控制监听

在 `/etc/compute-lease/api.env` 追加（只对节点内网开放防火墙）：

```text
NODE_CONTROL_ADDR=0.0.0.0:9443
NODE_CONTROL_TLS_CERT_FILE=/etc/compute-lease/keys/node-control-server.crt
NODE_CONTROL_TLS_KEY_FILE=/etc/compute-lease/keys/node-control-server.key
NODE_CONTROL_CLIENT_CA_FILE=/etc/compute-lease/keys/node-ca.crt
```

```bash
sudo systemctl restart compute-lease-api
```

### 8.3 注册节点

当前没有管理 API/CLI，测试环境直接写 `nodes` 表（先按第 7 节写入区域；字段必须符合节点目录）。目录中 `trust` 均为 `platform`，`cn-gd`（`dgx-spark-128g`、`l40s-48g`）的 `location_class` 为 `same_city`；`cn-bj`（`dgx-spark-128g`）、`us-east`（两种）、`us-west`（`l40s-48g`）、`sg`（`dgx-spark-128g`）均为 `same_region`：

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
VALUES ('nd_test_1', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform',
        'sha256:<客户端证书指纹>', 'available');
SQL
```

### 8.4 配置并启动 nodeagent

先在节点机器安装 `nodeagent`、`frpc`（v0.72.1）以及 Docker（`NODE_RUNTIME=docker` 时需要）。下面是最小配置（`fake` 模式只验证控制通道/supervisor，不接网关和隧道）。

节点是独立机器时，先按第 2 节创建 `lease` 用户和目录，并把 `nodeagent` 放到 `/opt/compute-lease/bin/`。`api.internal` 必须能从节点解析到 API 主机。然后通过安全通道把 `nd_test_1.crt`、`nd_test_1.key`、`node-ca.crt` 复制到节点的 `/etc/compute-lease/node/`（**不要**复制 `node-ca.key`）：

```bash
sudo install -d -o lease -g lease -m 0700 /etc/compute-lease/node
# 把上述三个文件复制到该目录后：
sudo chown -R lease:lease /etc/compute-lease/node
sudo chmod 600 /etc/compute-lease/node/nd_test_1.key
```

写入环境文件：

```bash
sudo tee /etc/compute-lease/nodeagent.env >/dev/null <<'EOF'
NODE_API_URL=https://api.internal:9443
NODE_CERT_FILE=/etc/compute-lease/node/nd_test_1.crt
NODE_KEY_FILE=/etc/compute-lease/node/nd_test_1.key
NODE_CA_FILE=/etc/compute-lease/node/node-ca.crt
NODE_SERVER_NAME=api.internal
NODE_ID=nd_test_1
NODE_HEARTBEAT_INTERVAL=5s
NODE_MODE=fake
NODE_RUNTIME=dev-cpu
EOF
sudo chown root:root /etc/compute-lease/nodeagent.env
sudo chmod 600 /etc/compute-lease/nodeagent.env
```

创建 `/etc/systemd/system/compute-lease-nodeagent.service`：

```ini
[Unit]
Description=smartLease Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lease
Group=lease
# NODE_RUNTIME=docker 时取消注释（docker 组等同于 root 权限）
# SupplementaryGroups=docker
WorkingDirectory=/var/lib/compute-lease
EnvironmentFile=/etc/compute-lease/nodeagent.env
ExecStart=/opt/compute-lease/bin/nodeagent
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/compute-lease
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now compute-lease-nodeagent
journalctl -u compute-lease-nodeagent -f   # 应持续看到 nodeagent heartbeat
```

> 心跳或部署出错时 `nodeagent` 会直接退出（例如 API 重启期间），由 systemd 的 `Restart=on-failure` 重新拉起，因此请保留该设置。

真实数据面（`NODE_MODE=real`）还需要：

- `NODE_RUNTIME=docker` 且设置 `NODE_VLLM_IMAGE=<vLLM 镜像>`；可选 `NODE_DOCKER_BIN`（默认 `docker`）。`nodeagent` 启动容器时不传 `--gpus`，也不挂载模型目录，因此节点的 Docker 必须把 NVIDIA 设为默认 runtime，镜像也必须能自行取得模型权重。
- `NODE_LEASE_CERT_DIR=<绝对路径>`：每个租约的 TLS 证书/私钥，按 `<lease-label>.crt` / `<lease-label>.key` 命名（`ls_ab12` → `ls-ab12`），私钥权限必须为 `0600`，域名格式 `<lease>.<region>.<endpoint-domain>`。**平台自动签发证书尚未实现（`IMPLEMENTATION.md` §12.1）**，测试时需要手工放入。
- `NODE_TUNNEL_CONFIG`（由 `nodeagent` 写入，须放在可写目录，如 `/var/lib/compute-lease/frpc.toml`）、`NODE_TUNNEL_TOKEN_FILE`（两者均为绝对路径）、`NODE_TUNNEL_SERVER_ADDR`、`NODE_TUNNEL_SERVER_PORT`（默认 7000）、`NODE_TUNNEL_CA_FILE` 或 `NODE_TUNNEL_USE_SYSTEM_CA=true`、可选 `NODE_TUNNEL_SERVER_NAME`、`NODE_FRPC_BIN`（默认 `frpc`）、`NODE_ENDPOINT_DOMAIN`（默认 `ep.ql.example`）、`NODE_GATEWAY_ADDR`（默认 `127.0.0.1:0`）。
- frps 服务：仓库的 `deploy/dev/frps/frps.toml` + `docker-compose.yml` 只有 **dev-only 单租户共享 token** 配置（审计 M4）。生产需要每节点独立凭据、frps 插件校验 `customDomains` 归属、每区域 ≥2 实例，当前尚未实现。

### 8.5 认领节点（出租方）

认领前需要满足：

- 所有者已是有效出租方：运行 `butler lessor apply --name "<显示名>"`，再用自己的 passkey 在返回的 `/confirm/...` 页面批准。
- 节点已注册（8.3）、状态为 `available`、没有所有者、未在退役，且与出租方资料在同一区域。
- 数据库已应用迁移 `0030`，节点上的 `nodeagent` 是支持 `claim-code` 的版本，API 已启用节点控制通道（8.2）。

节点所有者认领节点时，必须证明自己控制这台机器：在节点上用同一份环境变量运行 `nodeagent claim-code`，得到一次性认领码（15 分钟有效，只能用一次，重新申请会使旧码失效）：

```bash
sudo sh -c 'set -a; . /etc/compute-lease/nodeagent.env; exec /opt/compute-lease/bin/nodeagent claim-code'
```

然后由所有者的 agent 调用 `POST /v1/lessors/nodes/{node_id}/claim`，请求体为 `{"claim_code":"qnc_..."}`，并带 `Idempotency-Key` 和 agent 签名。`butler` 目前没有认领命令，需要由 agent 直接调用 REST API。认领码错误、过期、已使用或上述条件不满足时，一般返回与节点不存在相同的 404。认领后可用 `butler lessor nodes` 查看。认领码等同于密码，不要写入日志或工单。

## 9. 验证清单

```bash
# 1. 服务状态
sudo systemctl is-active compute-lease-api compute-lease-worker

# 2. 公共目录（无需登录）
curl -fsS https://lease.example.com/v1/catalog/models | head -c 300

# 3. 受保护路由未签名必须 401
curl -s -o /dev/null -w '%{http_code}\n' https://lease.example.com/v1/wallet   # 期望 401

# 4. 审批页面
curl -s -o /dev/null -w '%{http_code}\n' https://lease.example.com/link       # 期望 200

# 5. 数据库迁移版本（新终端需重新 export DATABASE_OWNER_URL，见 3.2）；不应有 Pending
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status

# 6. CLI 绑定与读接口
export BUTLER_API_URL='https://lease.example.com'
/opt/compute-lease/bin/butler auth whoami
/opt/compute-lease/bin/butler wallet get
/opt/compute-lease/bin/butler lease list
```

预期：API/worker 日志无报错；worker 启动日志包含各任务周期；`butler lease list` 正常返回 JSON；worker 日志无 `ALERT ledger chain verification FAILED`；如启用了节点，节点心跳正常。

## 10. 升级与日常运维

```bash
# 更新源码后重新构建
cd /opt/compute-lease/src
sudo -u lease git pull   # 源码目录属于 lease
export PATH=/usr/local/go/bin:$PATH
for c in api worker butler nodeagent mcp; do
  sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease go build -trimpath -o "/opt/compute-lease/bin/$c" "./cmd/$c"
done

# 数据库迁移（使用 owner 角色，先备份）
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up

sudo systemctl restart compute-lease-api compute-lease-worker
```

- 从旧版本升级时：如果数据库版本低于 18，先按 3.1 由超级用户创建 `lease_app`；在 `worker.env` 中加入 `PLATFORM_SIGNING_KEY_FILE`（4.4）；并更新、重启每个节点上的 `nodeagent`（旧版本没有 `claim-code`）。
- 备份：定期使用 `pg_dump`/`pg_basebackup`；账本是 append-only（数据库触发器禁止 UPDATE/DELETE/TRUNCATE），但 owner 角色仍应严格限制访问。
- 多个 `worker` 实例可同时运行（每个任务通过 PostgreSQL advisory lock 单活），但请确保它们连接同一个数据库并配置相同 `ENDPOINT_DOMAIN`。
- 日志通过 journald 收集；worker 检测到账本断链会输出 `ALERT ledger chain verification FAILED`，需告警。
- 轮换：`SESSION_SECRET` 轮换会让现有审批页会话失效；`PLATFORM_SIGNING_KEY_FILE` 不要随意轮换，否则历史合同的 lessor 签名身份会变化。生产必须改用 KMS/HSM（待实现）。
- 所有密钥/环境文件保持 `0600`，不要把 `mcp-http-token`、`qla_`/`qlr_`、`qht_`、`qlk_`、`qls_`、`qnc_`、webhook secret（`whsec_`） 写入日志或提交到仓库。

## 11. 常见问题

- **API 启动报 `PLATFORM_SIGNING_KEY_FILE: ... permissions ... too open`**：文件权限必须是恰好 `0600` 且是普通文件（不能是符号链接）。
- **浏览器 passkey 注册/登录失败**：确认浏览器访问的是 HTTPS 域名且与 `APP_BASE_URL` 一致；检查 `WEBAUTHN_RPID`、`WEBAUTHN_ORIGINS`；`SECURE_COOKIES=true` 时纯 HTTP 无法保留会话。
- **CLI 报签名/401**：`PUBLIC_API_HOST` 必须是 CLI 实际访问的主机（含非默认端口），且 `BUTLER_API_URL` 必须是 `https://` 非 loopback 地址；CLI 凭据绑定到登录时的 API origin，换域名需重新 `butler auth login`。
- **绑定后审批页没有钱包**：当前没有钱包开通页面，需要按第 7 节先注册 passkey 得到用户，再为用户插入 `wallets` 行。
- **节点注册后心跳 401**：检查 `cert_fp` 是否为客户端证书 DER 的 `sha256:<64hex>`，证书是否由 API 配置的 client CA 签发，节点服务器名/SAN 是否匹配 `NODE_SERVER_NAME`，API 是否启用了 `NODE_CONTROL_ADDR`。
- **迁移 `0018` 报 `permission denied to create role`**：按 3.1 由超级用户创建 `lease_app`，然后重新执行 `up`。
- **按量/套餐用量不入账，worker 日志出现 `platform signer not configured`**：在 `worker.env` 设置与 `api` 相同的 `PLATFORM_SIGNING_KEY_FILE` 并重启 `worker`。
- **多个用户同时收到 `429`**：见第 12 节第 10 项，反向代理后所有客户端共用一个限流额度。
- **节点 real 模式报缺证书/隧道变量**：`NODE_MODE=real` 强制要求 `NODE_LEASE_CERT_DIR`、`NODE_TUNNEL_CONFIG`、`NODE_TUNNEL_TOKEN_FILE`、`NODE_TUNNEL_SERVER_ADDR` 和 CA 校验配置。

## 12. 已知限制（生产上线前必须解决/决策）

本指南当前验证的是测试机/预发部署；以下项目尚未具备生产条件：

1. **平台签名密钥**：只有 dev-only `FileSigner`；生产 KMS/HSM 尚未接入（`IMPLEMENTATION.md` §12.2）。
2. **支付通道**：真实支付 rail 未实现；`DEV_FAKE_PAYMENTS=true` 仅可用于测试，生产禁止。
3. **frps 多租户与高可用**：dev 配置仍使用共享 `FRP_DEV_TOKEN`（仅开发/测试）。审计 M4 的代码路径已实现（每节点凭据 broker、`cmd/frps-plugin` 的 `Login`/`NewProxy`/`Ping` 插件、`nodeagent` 的 `NODE_TUNNEL_CREDENTIAL_BROKER=true`，示例见 `deploy/prod/frps/frps.example.toml`）；生产仍需要每地域 ≥2 实例与 DNS 故障转移、稳定 CA 证书、节点证书生命周期和插件只读数据库角色（`docs/AUDIT-M4-M5-INFRA.md` M4）。
4. **Webhook 签名密钥**：迁移 0037 后数据库只保存信封密文（`secret_ciphertext`/`secret_wrapped_key`/密钥 id/version；旧明文订阅与投递会被清空，需重新创建订阅）。`WEBHOOK_SECRET_KEY_FILE` 是显式的**仅开发用**本地密钥文件 provider（AES-256-GCM DEK + KEK，详见 `docs/AUDIT-M4-M5-INFRA.md` M5）；生产仍需与平台签名密钥分离的 KMS 信封加密和仅 worker 可解密的 IAM（M5）。
5. **per-lease 证书签发/投递**：平台 CA 与自动签发/投递未实现（`IMPLEMENTATION.md` §12.1）；`nodeagent` real 模式的租约证书需手工放置。
6. **用户/钱包开通**：没有注册/开户页面，需手工 SQL 初始化用户钱包（第 7 节）。
7. **Endpoint 域名**：`api` 内置默认 `ep.ql.example`，未通过 env 配置；DNS/frps 域名与证书需与之一致（`IMPLEMENTATION.md` §12.1）。
8. **节点注册**：只有内部 service 方法，没有管理 API/CLI；测试机通过 SQL 插入（第 8.3 节）。为按量/套餐合约提供算力的 pool deployment 同样只有内部方法，没有它就无法创建 token session。
9. **其他延期项**：`reports/ask` 默认本地确定性模型（真实 LLM 待 `IMPLEMENTATION.md` §12.5）、IM 通知未接入、部分保留期/审计清理策略未定（`IMPLEMENTATION.md` §12.6）、外部安全评审/渗透测试/区域合规检查未完成（launch gate）。
10. **反向代理后的限流**：`api` 按 TCP 对端 IP 限流（每分钟 240 次请求、10 次绑定码尝试），并有意忽略 `X-Forwarded-For`。经 Nginx 转发后，所有客户端共用同一额度，目前没有环境变量可调整。
11. **出租方收款**：收入会入账，但 `/owner` 的提现只记录申请，不会实际付款。
12. **示例数据**：价格表、节点目录和市场参考价均为内置示例数据；用户提交的基准测试只做校验和记录，平台不会实际运行。
13. **上线前人工认证清单（launch gate）**：生产必须通过 HTTPS 域名访问审批页，且 `APP_BASE_URL` / `WEBAUTHN_RPID` / `WEBAUTHN_ORIGINS` 指向该域名（开发环境的 `localhost` 绑定仅用于本地测试，不是设计限制）；Linux 桌面用户需自备 FIDO2/WebAuthn 安全密钥（或手机跨设备验证），系统无内置 passkey；注册时展示的一次性恢复码是丢失 passkey 后的唯一自助恢复路径（无 TOTP/密码后备），上线前确认用户已妥善保存恢复码，并验证一次完整的“丢失 passkey → 恢复码 → 注册新 passkey”流程。

---

# English

## 1. Target architecture

| Process | Role | Required |
|---|---|---|
| PostgreSQL 16 | Single source of truth (ledger, leases, wallets, events, …) | Yes |
| `api` | REST `/v1/*`, approval pages `/link`, `/confirm/{id}`, owner console `/owner`, admin console `/admin`, optional mTLS node-control channel `/node/v1/*` | Yes |
| `worker` | Background jobs: billing, usage ingest, renewal, lease timers, plan expiry refunds and throughput guarantees, lessor calendar/reputation/node retirement, SLA, webhooks, GC, ledger verification (advisory-locked; multiple instances allowed) | Yes |
| Nginx (or Caddy) | TLS termination and reverse proxy to `api`, unbuffered SSE | Recommended (HTTPS is required for browser passkeys) |
| `nodeagent` | Optional GPU-node data plane: mTLS control loop, vLLM supervisor, gateway, frpc tunnel | Only for deploying real leases |
| `frps` | In-region SNI-passthrough tunnel server | Only with `NODE_MODE=real`; the repo currently ships a **dev-only** config |
| `butler` / `mcp` | Client-side CLI / MCP server, not long-running server daemons | Used for binding and testing |

## 2. Prerequisites

For Ubuntu 22.04/24.04 (with `sudo`):

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates build-essential openssl nginx postgresql postgresql-client

# Verify PostgreSQL is version 16 (Ubuntu 24.04 ships 16; 22.04 ships 14)
psql --version

# Only if the version is below 16: install from the PGDG repo, then check which port 16 uses (pg_lsclusters)
# sudo apt-get install -y postgresql-common
# sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
# sudo apt-get install -y postgresql-16
```

Install Go (`go.mod` requires Go `1.26.12`; replace `linux-amd64` with `linux-arm64` on ARM):

```bash
GO_VERSION=1.26.12
curl -LO "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf "go${GO_VERSION}.linux-amd64.tar.gz"
echo 'export PATH=/usr/local/go/bin:$PATH' | sudo tee /etc/profile.d/go.sh
export PATH=/usr/local/go/bin:$PATH
go version
```

Create the service user and directories (`/opt/compute-lease` holds no secrets and needs `0755`; otherwise an ordinary sudo user cannot enter the source directory or run `goose`/`butler`):

> The product is now called smartLease, but internal names are unchanged: the `compute-lease` directories and services, the `compute_lease` database and the Go module path. Do not rename them.

```bash
sudo useradd --system --create-home --home-dir /var/lib/compute-lease --shell /usr/sbin/nologin lease
sudo install -d -o lease -g lease -m 0755 /opt/compute-lease /opt/compute-lease/bin
sudo install -d -o lease -g lease -m 0750 /var/lib/compute-lease
sudo install -d -o root -g root -m 0755 /etc/compute-lease
sudo install -d -o lease -g lease -m 0700 /etc/compute-lease/keys
```

Get the source and build the binaries (replace `<repo-url>`, or copy the repository to the host first):

```bash
sudo git clone <repo-url> /opt/compute-lease/src
sudo chown -R lease:lease /opt/compute-lease/src
cd /opt/compute-lease/src

export PATH=/usr/local/go/bin:$PATH
for c in api worker butler nodeagent mcp; do
  sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease go build -trimpath -o "/opt/compute-lease/bin/$c" "./cmd/$c"
done

# goose migration tool (pinned version from the Makefile)
sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease GOBIN=/opt/compute-lease/bin \
  go install github.com/pressly/goose/v3/cmd/goose@v3.30.2
/opt/compute-lease/bin/goose -version
```

## 3. PostgreSQL setup

### 3.1 Create the owner role and database

Migrations run as a dedicated **owner role**; `api`/`worker` use a restricted **runtime role** at runtime (audit M6).

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE lease_owner LOGIN PASSWORD '<owner-strong-password>';
CREATE ROLE lease_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE DATABASE compute_lease OWNER lease_owner;
SQL
```

> A superuser must create `lease_app` here first. `lease_owner` has no `CREATEROLE` privilege, so without the role migration `0018_ledger_roles.sql` fails with `permission denied to create role` and the database stops at version 17. If that happens, create the role and run `up` again.

> If PostgreSQL listens on a remote interface, configure `pg_hba.conf` and `listen_addresses`, use TLS (`sslmode=require` or `verify-full`), and never expose 5432 to the public network.

### 3.2 Run migrations as the owner role

```bash
export DATABASE_OWNER_URL='postgres://lease_owner:<owner-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require'

/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status
```

The newest migration in the current source is `0045_wallet_statement.sql`; `status` should show every file as applied. Later migrations are applied with the same `up` command.

> **Customer statement issuer settings (C2-04):** set `COMPANY_LEGAL_NAME`, `COMPANY_ADDRESS` and `COMPANY_REG_NO` in the API environment to enable monthly statements. If any is empty, the statement page shows "Statements are not ready yet." and no statement is rendered.
>
> **Wallet deletion after `0045_wallet_statement.sql`:** every wallet has an append-only `wallet_topups` opening row (FK to `wallets`), and `audit_log.wallet_id` also references wallets; deleting a wallet requires handling/pruning those rows first, not a plain `DELETE FROM wallets`.
>
> **Before migration `0045_wallet_statement.sql` (`wallet_topups`/opening rows): stop `api` and `worker` first.** The migration locks `wallets` and `ledger_entries` and snapshots every wallet balance into an opening row. From then on nobody may change `wallets.balance` by hand: every balance movement must go through the application so it has a matching ledger entry / `wallet_topups` row (statements refuse to render when the balance does not add up).

### 3.3 Create the runtime login role and grants

Migration `0018_ledger_roles.sql` grants privileges to the `NOLOGIN` group role `lease_app` (full DML on business tables; only `SELECT, INSERT` on `ledger_entries`). Create a login role for `api`/`worker` in that group, and add the missing `bigserial` sequence grants needed for `audit_log`/`events`/`lessor_reputation_events` inserts (the migrations do not grant them):

```bash
sudo -u postgres psql -d compute_lease <<'SQL'
CREATE ROLE lease_runtime LOGIN PASSWORD '<runtime-strong-password>';
GRANT lease_app TO lease_runtime;
SQL

# Run as the migration owner role (or superuser): sequence privileges
psql "$DATABASE_OWNER_URL" <<'SQL'
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lease_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO lease_app;
SQL
```

Use this URL for `api`/`worker`:

```text
postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
```

## 4. Keys and configuration

### 4.1 Platform signing key

This version only ships the file-based `FileSigner` (**development/testing only**; production needs KMS/HSM, see `IMPLEMENTATION.md` §12.2). It requires a regular file with exact mode `0600`, containing a single PKCS#8 `PRIVATE KEY` PEM block for an Ed25519 key.

```bash
sudo -u lease openssl genpkey -algorithm ED25519 \
  -out /etc/compute-lease/keys/platform-signing-key.pem
sudo chmod 600 /etc/compute-lease/keys/platform-signing-key.pem
sudo chown lease:lease /etc/compute-lease/keys/platform-signing-key.pem
ls -l /etc/compute-lease/keys/platform-signing-key.pem   # must be -rw-------
```

- Keep this key safe; it is the platform's lessor signing identity.
- Never commit the key file.
- The `worker` needs the **same** key (see 4.4). If it runs on another host, copy the key there over a secure channel.

### 4.2 Session secret

```bash
openssl rand -hex 32
# Put the output into SESSION_SECRET in /etc/compute-lease/api.env (at least 32 bytes)
```

### 4.3 API environment file

Create `/etc/compute-lease/api.env` (mode `0600 root:root`):

```bash
sudo tee /etc/compute-lease/api.env >/dev/null <<'EOF'
DATABASE_URL=postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
APP_BASE_URL=https://lease.example.com
PUBLIC_API_HOST=lease.example.com
SESSION_SECRET=<openssl-rand-hex-32>
PLATFORM_SIGNING_KEY_FILE=/etc/compute-lease/keys/platform-signing-key.pem
WEBHOOK_SECRET_KEY_FILE=/etc/compute-lease/keys/webhook-secret-keys.json
ADDR=127.0.0.1:8080
SECURE_COOKIES=true

# Optional: enable the dev Fake payment rail on a test host (never in production)
# DEV_FAKE_PAYMENTS=true

# Optional: if the approval pages and API use different hostnames
# APP_BASE_URL=https://app.example.com
# PUBLIC_API_HOST=api.example.com
# WEBAUTHN_RPID=app.example.com
# WEBAUTHN_ORIGINS=https://app.example.com

# Optional: enable the mTLS node-control channel (section 8)
# NODE_CONTROL_ADDR=0.0.0.0:9443
# NODE_CONTROL_TLS_CERT_FILE=/etc/compute-lease/keys/node-control-server.crt
# NODE_CONTROL_TLS_KEY_FILE=/etc/compute-lease/keys/node-control-server.key
# NODE_CONTROL_CLIENT_CA_FILE=/etc/compute-lease/keys/node-ca.crt

# Optional: business settings (defaults shown)
# LEASE_MIN_SLOT_HOURS=4
# NODE_RETIREMENT_NOTICE_DAYS=30
# OWNER_REVENUE_SHARE_BPS=7000
# ROUTER_BEST_VALUE_WEIGHTS=0.40,0.35,0.15,0.10
# BENCHMARK_FRESHNESS_DAYS=90
# MARKET_DATA_MAX_AGE_DAYS=90
EOF
sudo chown root:root /etc/compute-lease/api.env
sudo chmod 600 /etc/compute-lease/api.env
```

Key variables:

| Variable | Meaning |
|---|---|
| `APP_BASE_URL` | Public HTTPS base URL used for `/link` and `/confirm` links, WebAuthn defaults and the default signature host |
| `PUBLIC_API_HOST` | Public API host (`host` or `host:port`, **no scheme/path**) bound into v2 request signatures; defaults to the host of `APP_BASE_URL` |
| `WEBAUTHN_RPID` / `WEBAUTHN_ORIGINS` | Default to values derived from `APP_BASE_URL`; set them to the browser-visible approval-page origin when using separate hosts |
| `SECURE_COOKIES` | Defaults to `true`; set `false` only for plain-HTTP localhost debugging |
| `SESSION_SECRET` | At least 32 bytes |
| `PLATFORM_SIGNING_KEY_FILE` | Ed25519 PKCS#8 PEM, must be mode `0600` |
| `DEV_FAKE_PAYMENTS` | Test hosts only; do not set in production |
| `DEV_EPHEMERAL_PLATFORM_SIGNER` | Development-only ephemeral key; do not set when a key file is configured |
| `ADDR` | Defaults to `:8080`; use `127.0.0.1:8080` behind a reverse proxy |
| `LEASE_MIN_SLOT_HOURS` | Shortest short-slot whole-node rental in hours; positive integer, default `4` |
| `NODE_RETIREMENT_NOTICE_DAYS` | Node retirement notice in days; positive integer, default `30`. Keep `api` and `worker` the same |
| `OWNER_REVENUE_SHARE_BPS` | Lessor revenue share in basis points, `0` to `10000`, default `7000` (70%). `api` and `worker` **must** match, because both settle revenue |
| `ROUTER_BEST_VALUE_WEIGHTS` | Weights of the `best_value` routing strategy, in the order price, decode speed, reputation, uptime; four non-negative decimals that sum to exactly 1 |
| `BENCHMARK_FRESHNESS_DAYS` | Oldest benchmark, in days, that routing may use; default `90` |
| `MARKET_DATA_MAX_AGE_DAYS` | Oldest market reference price, in days, that the cost comparison report may cite; default `90` |

> URL-encode passwords inside the DSN and replace every `<...>` placeholder with real values.

### 4.4 Worker environment file

Create `/etc/compute-lease/worker.env` (mode `0600 root:root`):

```bash
sudo tee /etc/compute-lease/worker.env >/dev/null <<'EOF'
DATABASE_URL=postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
APP_BASE_URL=https://lease.example.com
ENDPOINT_DOMAIN=ep.ql.example
PLATFORM_SIGNING_KEY_FILE=/etc/compute-lease/keys/platform-signing-key.pem
WEBHOOK_SECRET_KEY_FILE=/etc/compute-lease/keys/webhook-secret-keys.json

# Optional job intervals (Go durations; must be positive)
# BILLING_INTERVAL=5m
# USAGE_INTERVAL=1m
# RENEWAL_INTERVAL=5m
# LEASE_TIMER_INTERVAL=1m
# EVENTS_RETENTION_INTERVAL=1h
# WEBHOOK_INTERVAL=5s
# SLA_PROBE_INTERVAL=1m
# SLA_SETTLE_INTERVAL=1m
# MIGRATION_OFFER_INTERVAL=1m
# GC_INTERVAL=1h
# LEDGER_VERIFY_INTERVAL=1h
# PLAN_EXPIRE_INTERVAL=5m
# PLAN_GUARANTEE_INTERVAL=5m
# CALENDAR_DRAIN_INTERVAL=1m
# CALENDAR_DRAIN_LEAD=15m
# LESSOR_REPUTATION_INTERVAL=15m
# NODE_RETIRE_INTERVAL=5m

# Optional business settings; must match api.env
# NODE_RETIREMENT_NOTICE_DAYS=30
# OWNER_REVENUE_SHARE_BPS=7000

# Optional: import market reference prices (default off; currently built-in sample data only, no network)
# MARKETDATA_IMPORT=on
# MARKETDATA_IMPORT_INTERVAL=1h
EOF
sudo chown root:root /etc/compute-lease/worker.env
sudo chmod 600 /etc/compute-lease/worker.env
```

> **`PLATFORM_SIGNING_KEY_FILE` must be the same key the `api` uses.** Without it the `worker` still starts, but it cannot bill usage on flow (pay per token) and plan (prepaid) contracts. Those batches stay pending and are billed once the key is set and the worker restarted.
>
> The built-in market prices cover `cn-gd` only. Insert that region (section 7) before turning on `MARKETDATA_IMPORT`.

> The `api` currently computes endpoint URLs with the built-in default domain `ep.ql.example` (not yet configurable by env; see `IMPLEMENTATION.md` §12.1). Keep `ENDPOINT_DOMAIN=ep.ql.example` on a test host unless you also change the code.

## 5. systemd services

Create `/etc/systemd/system/compute-lease-api.service`:

```ini
[Unit]
Description=smartLease API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lease
Group=lease
WorkingDirectory=/var/lib/compute-lease
EnvironmentFile=/etc/compute-lease/api.env
ExecStart=/opt/compute-lease/bin/api
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Create `/etc/systemd/system/compute-lease-worker.service`:

```ini
[Unit]
Description=smartLease Worker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lease
Group=lease
WorkingDirectory=/var/lib/compute-lease
EnvironmentFile=/etc/compute-lease/worker.env
ExecStart=/opt/compute-lease/bin/worker
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now compute-lease-api compute-lease-worker
sudo systemctl status compute-lease-api compute-lease-worker --no-pager
```

Follow logs (secrets are redacted):

```bash
journalctl -u compute-lease-api -f
journalctl -u compute-lease-worker -f
```

> If PostgreSQL is local on the same host, you may use `After=network-online.target postgresql.service` for the API unit.

## 6. Reverse proxy and HTTPS (Nginx)

WebAuthn/passkeys require a secure context: **browsers must use an HTTPS hostname** (`https://localhost` is also allowed; plain remote HTTP/IP is not). On a test host use Let's Encrypt or a trusted internal CA.

Example `/etc/nginx/sites-available/compute-lease` (one hostname serving `/v1` API and `/link`, `/confirm` pages):

```nginx
server {
    listen 80;
    server_name lease.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name lease.example.com;

    ssl_certificate     /etc/letsencrypt/live/lease.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/lease.example.com/privkey.pem;

    client_max_body_size 2m;

    # SSE stream: disable buffering and extend the read timeout
    location = /v1/events/stream {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
```

Enable and check:

```bash
sudo ln -s /etc/nginx/sites-available/compute-lease /etc/nginx/sites-enabled/compute-lease
sudo nginx -t
sudo systemctl reload nginx
```

Firewall:

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
# Do not expose 5432; restrict the node-control port (e.g. 9443) to the node network
# sudo ufw allow from <node-cidr> to any port 9443 proto tcp
```

> For separate hostnames (e.g. `app.example.com` and `api.example.com`), proxy both `server_name` values to the same `127.0.0.1:8080` backend and set `APP_BASE_URL=https://app.example.com`, `PUBLIC_API_HOST=api.example.com`, `WEBAUTHN_RPID=app.example.com`, `WEBAUTHN_ORIGINS=https://app.example.com`.

## 7. Seed a region, create a wallet, and bind the first agent

Migrations do not seed regions/users/wallets, and this build has no signup or wallet-provisioning page. For a test host:

Insert the region you use (only the regions below exist, and the values must match the built-in catalog):

| id | currency | timezone | jurisdiction |
|---|---|---|---|
| `cn-gd` | `CNY` | `Asia/Shanghai` | `CN` |
| `cn-bj` | `CNY` | `Asia/Shanghai` | `CN` |
| `us-east` | `USD` | `America/New_York` | `US` |
| `us-west` | `USD` | `America/Los_Angeles` | `US` |
| `sg` | `SGD` | `Asia/Singapore` | `SG` |

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true)
ON CONFLICT (id) DO NOTHING;
SQL
```

Bind an agent from the test host or a client machine (`butler` and `mcp` share the same per-user credential store; on a headless server set `BUTLER_KEYCHAIN=file` to use the 0600 file store):

```bash
export BUTLER_API_URL='https://lease.example.com'
/opt/compute-lease/bin/butler auth login --name "test-agent"
```

First binding on a fresh database:

1. Open the printed `verification_uri` (`https://lease.example.com/link`), enter the `user_code`, and register a passkey. This creates a row in `users`.
2. There is no wallet yet, so approval cannot complete. Look up the new user and insert a test wallet (100.00 CNY balance):

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
SELECT id, created_at FROM users ORDER BY created_at DESC LIMIT 1;

INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
VALUES ('w_test', '<user-id-from-above>', 'cn-gd', 'CNY', 100.00, 0);
SQL
```

3. Return to `/link`, sign in with the passkey just registered, and complete approval (if the code expired, rerun `butler auth login`).
4. Verify:

```bash
/opt/compute-lease/bin/butler auth whoami
/opt/compute-lease/bin/butler wallet get
/opt/compute-lease/bin/butler catalog models --region cn-gd
```

If the API runs with `DEV_FAKE_PAYMENTS=true`, you can also test the dev Fake top-up:

```bash
/opt/compute-lease/bin/butler wallet topup --amount 50
```

> Real payment rails are not implemented; without `DEV_FAKE_PAYMENTS`, top-up returns `403 HUMAN_APPROVAL_REQUIRED`. A test wallet can also be funded directly in SQL.

To use the admin console at `/admin` (deny lessor applications, suspend lessors, shorten retirement notice, record disputes), grant the `admin` role in SQL; there is no other way yet:

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO user_roles (user_id, role, granted_at)
VALUES ('<user-id>', 'admin', now())
ON CONFLICT DO NOTHING;
SQL
```

The user signs in with a passkey at `/link` first, then opens `/admin`. It returns 401 when signed out and 403 without the role.

## 8. (Optional) Deploy nodeagent and the mTLS node-control channel

Only needed if you run real leases on a GPU node. The control channel uses TLS 1.3 + mTLS; node identity is the SHA-256 fingerprint of the client certificate.

### 8.1 Generate the node-control PKI

```bash
sudo -u lease bash -c '
cd /etc/compute-lease/keys
openssl genrsa -out node-ca.key 4096
openssl req -x509 -new -nodes -key node-ca.key -sha256 -days 3650 \
  -subj "/CN=compute-lease-node-ca" -out node-ca.crt

# API node-control server certificate (SAN must match NODE_SERVER_NAME / URL hostname)
openssl genrsa -out node-control-server.key 2048
openssl req -new -key node-control-server.key -subj "/CN=api.internal" -out node-control-server.csr
printf "subjectAltName=DNS:api.internal\nextendedKeyUsage=serverAuth\n" > server.ext
openssl x509 -req -in node-control-server.csr -CA node-ca.crt -CAkey node-ca.key -CAcreateserial \
  -out node-control-server.crt -days 365 -sha256 -extfile server.ext

# Node client certificate
openssl genrsa -out nd_test_1.key 2048
openssl req -new -key nd_test_1.key -subj "/CN=nd_test_1" -out nd_test_1.csr
printf "extendedKeyUsage=clientAuth\n" > client.ext
openssl x509 -req -in nd_test_1.csr -CA node-ca.crt -CAkey node-ca.key -CAcreateserial \
  -out nd_test_1.crt -days 365 -sha256 -extfile client.ext
openssl x509 -in nd_test_1.crt -outform DER | openssl dgst -sha256
chmod 600 *.key
'
```

Prefix the printed hash with `sha256:` (lowercase) for `cert_fp`.

### 8.2 Enable the API node-control listener

Append to `/etc/compute-lease/api.env` (restrict port 9443 to the node network in the firewall):

```text
NODE_CONTROL_ADDR=0.0.0.0:9443
NODE_CONTROL_TLS_CERT_FILE=/etc/compute-lease/keys/node-control-server.crt
NODE_CONTROL_TLS_KEY_FILE=/etc/compute-lease/keys/node-control-server.key
NODE_CONTROL_CLIENT_CA_FILE=/etc/compute-lease/keys/node-ca.crt
```

```bash
sudo systemctl restart compute-lease-api
```

### 8.3 Register the node

There is no admin API/CLI yet; on a test host insert the `nodes` row directly (add the region first, section 7) using a catalog-valid combination. `trust` is always `platform`. `location_class` is `same_city` in `cn-gd` (`dgx-spark-128g`, `l40s-48g`) and `same_region` in `cn-bj` (`dgx-spark-128g`), `us-east` (both classes), `us-west` (`l40s-48g`) and `sg` (`dgx-spark-128g`):

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
VALUES ('nd_test_1', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform',
        'sha256:<client-cert-fingerprint>', 'available');
SQL
```

### 8.4 Configure and start nodeagent

Install `nodeagent`, `frpc` (v0.72.1), and Docker on the node (Docker is required for `NODE_RUNTIME=docker`). The steps below set up the minimal `fake` mode (control channel + supervisor smoke test; gateway/tunnel not wired).

If the node is a separate machine, first create the `lease` user and directories as in section 2 and put `nodeagent` in `/opt/compute-lease/bin/`. `api.internal` must resolve to the API host from the node. Then copy `nd_test_1.crt`, `nd_test_1.key` and `node-ca.crt` to `/etc/compute-lease/node/` over a secure channel (**never** copy `node-ca.key`):

```bash
sudo install -d -o lease -g lease -m 0700 /etc/compute-lease/node
# After copying the three files into that directory:
sudo chown -R lease:lease /etc/compute-lease/node
sudo chmod 600 /etc/compute-lease/node/nd_test_1.key
```

Write the environment file:

```bash
sudo tee /etc/compute-lease/nodeagent.env >/dev/null <<'EOF'
NODE_API_URL=https://api.internal:9443
NODE_CERT_FILE=/etc/compute-lease/node/nd_test_1.crt
NODE_KEY_FILE=/etc/compute-lease/node/nd_test_1.key
NODE_CA_FILE=/etc/compute-lease/node/node-ca.crt
NODE_SERVER_NAME=api.internal
NODE_ID=nd_test_1
NODE_HEARTBEAT_INTERVAL=5s
NODE_MODE=fake
NODE_RUNTIME=dev-cpu
EOF
sudo chown root:root /etc/compute-lease/nodeagent.env
sudo chmod 600 /etc/compute-lease/nodeagent.env
```

Create `/etc/systemd/system/compute-lease-nodeagent.service`:

```ini
[Unit]
Description=smartLease Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lease
Group=lease
# Uncomment for NODE_RUNTIME=docker (docker group membership is equivalent to root)
# SupplementaryGroups=docker
WorkingDirectory=/var/lib/compute-lease
EnvironmentFile=/etc/compute-lease/nodeagent.env
ExecStart=/opt/compute-lease/bin/nodeagent
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/compute-lease
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now compute-lease-nodeagent
journalctl -u compute-lease-nodeagent -f   # expect repeated "nodeagent heartbeat" lines
```

> `nodeagent` exits when a heartbeat or deployment fails, for example while the API restarts, and relies on `Restart=on-failure` to come back. Keep that setting.

For the real data plane (`NODE_MODE=real`) you additionally need:

- `NODE_RUNTIME=docker` and `NODE_VLLM_IMAGE=<vLLM image>`; optional `NODE_DOCKER_BIN` (default `docker`). `nodeagent` starts the container without `--gpus` and mounts no model directory, so Docker on the node must use NVIDIA as its default runtime and the image must be able to get the model weights itself.
- `NODE_LEASE_CERT_DIR=<absolute path>` containing per-lease TLS files named `<lease-label>.crt` / `<lease-label>.key` (`ls_ab12` → `ls-ab12`; keys must be mode `0600`), for domains `<lease>.<region>.<endpoint-domain>`. **Automated platform-issued lease certificates are not implemented yet (`IMPLEMENTATION.md` §12.1)**; place them manually on a test host.
- `NODE_TUNNEL_CONFIG` (written by `nodeagent`, so use a writable directory, e.g. `/var/lib/compute-lease/frpc.toml`), `NODE_TUNNEL_TOKEN_FILE` (both absolute paths), `NODE_TUNNEL_SERVER_ADDR`, `NODE_TUNNEL_SERVER_PORT` (default 7000), `NODE_TUNNEL_CA_FILE` or `NODE_TUNNEL_USE_SYSTEM_CA=true`, optional `NODE_TUNNEL_SERVER_NAME`, `NODE_FRPC_BIN` (default `frpc`), `NODE_ENDPOINT_DOMAIN` (default `ep.ql.example`), `NODE_GATEWAY_ADDR` (default `127.0.0.1:0`).
- An frps server: the repository's `deploy/dev/frps/frps.toml` + `docker-compose.yml` is a **dev-only single-tenant shared-token** setup (audit M4). Production needs per-node credentials, an frps plugin authorizing `customDomains` per node, ≥2 instances per region, and a stable CA certificate — none of which exist yet.

### 8.5 Claim a node (lessors)

Before claiming:

- The owner must be an active lessor: run `butler lessor apply --name "<display name>"`, then approve it with their own passkey on the returned `/confirm/...` page.
- The node must be registered (8.3), `available`, unowned, not retiring, and in the same region as the lessor profile.
- Migration `0030` must be applied, the node must run a `nodeagent` build that has `claim-code`, and the API must have the node-control channel enabled (8.2).

To claim a node, its owner must prove control of the machine: run `nodeagent claim-code` on the node with the same environment to get a one-time code (valid for 15 minutes, single use; asking again invalidates the previous code):

```bash
sudo sh -c 'set -a; . /etc/compute-lease/nodeagent.env; exec /opt/compute-lease/bin/nodeagent claim-code'
```

The owner's agent then calls `POST /v1/lessors/nodes/{node_id}/claim` with the body `{"claim_code":"qnc_..."}`, an `Idempotency-Key` and the agent signature. `butler` has no claim command yet, so the agent must call the REST API directly. A wrong, expired or used code, or an unmet condition above, generally returns the same 404 as an unknown node. After claiming, check with `butler lessor nodes`. Treat the code like a password: keep it out of logs and tickets.

## 9. Verification checklist

```bash
# 1. Service status
sudo systemctl is-active compute-lease-api compute-lease-worker

# 2. Public catalog (no auth required)
curl -fsS https://lease.example.com/v1/catalog/models | head -c 300

# 3. Protected route without signature must return 401
curl -s -o /dev/null -w '%{http_code}\n' https://lease.example.com/v1/wallet   # expect 401

# 4. Approval page
curl -s -o /dev/null -w '%{http_code}\n' https://lease.example.com/link       # expect 200

# 5. Migration version (in a new shell, export DATABASE_OWNER_URL again, see 3.2); nothing should be Pending
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status

# 6. CLI binding and read calls
export BUTLER_API_URL='https://lease.example.com'
/opt/compute-lease/bin/butler auth whoami
/opt/compute-lease/bin/butler wallet get
/opt/compute-lease/bin/butler lease list
```

Expected: API and worker logs show no errors; the worker startup log lists all job intervals; `butler lease list` returns JSON; the worker logs do not show `ALERT ledger chain verification FAILED`; if nodes are enabled, their heartbeats are healthy.

## 10. Upgrades and operations

```bash
# Rebuild after updating the source
cd /opt/compute-lease/src
sudo -u lease git pull   # the source tree belongs to lease
export PATH=/usr/local/go/bin:$PATH
for c in api worker butler nodeagent mcp; do
  sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease go build -trimpath -o "/opt/compute-lease/bin/$c" "./cmd/$c"
done

# Database migrations (owner role; back up first)
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up

sudo systemctl restart compute-lease-api compute-lease-worker
```

- When upgrading an older install: if the database is below version 18, have a superuser create `lease_app` first (3.1); add `PLATFORM_SIGNING_KEY_FILE` and `WEBHOOK_SECRET_KEY_FILE` to `worker.env` (4.4) and `WEBHOOK_SECRET_KEY_FILE` to `api.env` (4.3); generate the dev-only webhook key file with `go run ./cmd/webhook-keygen -out /etc/compute-lease/keys/webhook-secret-keys.json` (0600; production uses KMS); and update and restart `nodeagent` on every node (older builds have no `claim-code`). Migration 0037 drops existing plaintext webhook subscriptions/deliveries: agents must re-create subscriptions to receive a fresh secret.
- Control-plane-first upgrade (B5-03 request outcomes): update and restart the control plane (`api`) before any `nodeagent`. The control plane rejects unknown JSON fields, so an older `api` refuses a newer node agent's `POST /node/v1/request-outcomes` reports until the control plane is updated.
- Backups: use `pg_dump`/`pg_basebackup` regularly. The ledger is append-only (database triggers reject `UPDATE`/`DELETE`/`TRUNCATE`), but owner-role access must still be restricted.
- Multiple `worker` instances can run concurrently (each job uses a PostgreSQL advisory lock); ensure they share the same database and `ENDPOINT_DOMAIN`.
- Collect logs via journald; alert on `ALERT ledger chain verification FAILED`.
- Rotating `SESSION_SECRET` invalidates existing approval-page sessions; do not casually rotate `PLATFORM_SIGNING_KEY_FILE` (it is the lessor signing identity). Production must move to KMS/HSM (not implemented).
- Keep keys and env files `0600`; never log or commit `mcp-http-token`, `qla_`/`qlr_`, `qht_`, `qlk_`, `qls_`, `qnc_`, or webhook secrets (`whsec_`).

## 10.1 Provider performance prober (B5-06, owner setup)

The prober is a separate process that acts like an ordinary customer, opens sessions through the public API, sends the standard test requests and writes `perf_samples` rows directly to PostgreSQL. Run one prober per region.

1. **Probe wallet and cap.** Create a dedicated probe wallet in the prober's region and fund it. Set the probe agents' policy monthly spend cap high enough for continuous probe traffic (for example a few hundred CNY per month per region; see the cost notes in `docs/PERFORMANCE-BILLBOARD-BUILD.md` §5.1).
2. **Three probe agents.** Bind at least three agents to that wallet with `butler auth login`, each in its own butler config directory (`BUTLER_KEYCHAIN=file` and a separate `XDG_CONFIG_HOME` per agent is the simplest setup, so each directory has its own `butler/credentials.json`). Record the agent ids from `butler auth whoami`. List only those ids in the API environment `PERF_PROBE_AGENT_IDS=ag_...,ag_...,ag_...` and restart `api`. Agents not in that list get `403 FORBIDDEN_SCOPE` if they send `deployment_id` on `POST /v1/token/sessions`.
3. **Probe contracts and pool keys.** For every recipe to probe (for example `rc-12`), create and sign one flow token contract whose workload `ctx_in` is at least `30000` (`butler token contract create --kind flow --region <region> --recipe <recipe>`, then `butler token contract sign <contract_id>`). For each of the three identities, create one pool key on that contract (`butler token key create <contract_id>`); the plaintext `qlk_...` is shown only once. Store each identity's pool key in a `0600` file outside the repository. Pool keys and session keys are never logged by the prober.
4. **Prober config.** Set `PERF_PROBER_CONFIG` to a JSON file (paths may be absolute, or relative to the config file):

```json
{
  "region": "cn-gd",
  "api_url": "https://api.example.com",
  "prompt_seed_file": "/etc/compute-lease/probe/prompt-seed.bin",
  "identities": [
    {
      "name": "probe-a",
      "butler_config_dir": "/var/lib/compute-lease/probe/agent-a/butler",
      "pool_key_files": {"rc-12": "/etc/compute-lease/probe/keys/a-rc-12.qlk"}
    },
    {
      "name": "probe-b",
      "butler_config_dir": "/var/lib/compute-lease/probe/agent-b/butler",
      "pool_key_files": {"rc-12": "/etc/compute-lease/probe/keys/b-rc-12.qlk"}
    },
    {
      "name": "probe-c",
      "butler_config_dir": "/var/lib/compute-lease/probe/agent-c/butler",
      "pool_key_files": {"rc-12": "/etc/compute-lease/probe/keys/c-rc-12.qlk"}
    }
  ]
}
```

`prompt_seed_file` must contain at least 32 bytes of random data (a short human-chosen seed is brute-forceable offline; keep it `0600`). Generate one with `openssl rand -base64 48 > /etc/compute-lease/probe/prompt-seed.bin && chmod 0600 /etc/compute-lease/probe/prompt-seed.bin`. Run the prober on a small host with network access to the region's endpoint URLs and the database:

```bash
export DATABASE_URL='postgres://lease_runtime:...@127.0.0.1:5432/compute_lease?sslmode=require'
export PERF_PROBER_CONFIG=/etc/compute-lease/probe/prober.json
/opt/compute-lease/bin/prober
```

The prober aligns rounds to the standard intervals, picks an identity by hash of round and deployment, reuses sessions in memory for up to 23 hours, and writes one `perf_samples` row per deployment per round (`ON CONFLICT DO NOTHING`).

## 11. Troubleshooting

- **API fails with `PLATFORM_SIGNING_KEY_FILE: ... permissions ... too open`**: the key file must be a regular file with exact mode `0600` (not a symlink).
- **Browser passkey registration/login fails**: confirm the browser accesses the HTTPS hostname matching `APP_BASE_URL`; check `WEBAUTHN_RPID` and `WEBAUTHN_ORIGINS`; with `SECURE_COOKIES=true` plain HTTP cannot keep the session.
- **CLI gets signature/401 errors**: `PUBLIC_API_HOST` must be the host (including non-default port) the CLI actually uses, and `BUTLER_API_URL` must be `https://` for non-loopback hosts. CLI credentials are bound to the API origin at login; changing domains requires a new `butler auth login`.
- **Approval page has no wallet after binding**: there is no wallet-provisioning page; register a passkey first, then insert a `wallets` row for that user as shown in section 7.
- **Node heartbeat returns 401 after registration**: verify `cert_fp` is `sha256:<64 lowercase hex>` of the client cert DER, the cert chains to the API's configured client CA, the node hostname/SAN matches `NODE_SERVER_NAME`, and the API has `NODE_CONTROL_ADDR` enabled.
- **Migration `0018` fails with `permission denied to create role`**: create `lease_app` as a superuser (3.1), then run `up` again.
- **Flow/plan usage is not billed and the worker logs `platform signer not configured`**: set the same `PLATFORM_SIGNING_KEY_FILE` as the `api` in `worker.env` and restart the `worker`.
- **Several users get `429` at once**: see item 10 in section 12; behind a reverse proxy all clients share one rate limit.
- **Node real mode complains about missing certs/tunnel settings**: `NODE_MODE=real` requires `NODE_LEASE_CERT_DIR`, `NODE_TUNNEL_CONFIG`, `NODE_TUNNEL_TOKEN_FILE`, `NODE_TUNNEL_SERVER_ADDR`, and `NODE_TUNNEL_CA_FILE` or `NODE_TUNNEL_USE_SYSTEM_CA=true`.

## 12. Known limitations / before production

This guide is validated for test/staging hosts. The following are not production-ready yet:

1. **Platform signing key**: only the dev-only `FileSigner`; production KMS/HSM is not integrated (`IMPLEMENTATION.md` §12.2).
2. **Payment rails**: real rails are stubbed; `DEV_FAKE_PAYMENTS=true` is test-only and must never be enabled in production.
3. **frps 多租户与高可用**：dev 配置仍使用共享 `FRP_DEV_TOKEN`（仅开发/测试）。审计 M4 的代码路径已实现（每节点凭据 broker、`cmd/frps-plugin` 的 `Login`/`NewProxy`/`Ping` 插件、`nodeagent` 的 `NODE_TUNNEL_CREDENTIAL_BROKER=true`，示例见 `deploy/prod/frps/frps.example.toml`）；生产仍需要每地域 ≥2 实例与 DNS 故障转移、稳定 CA 证书、节点证书生命周期和插件只读数据库角色（`docs/AUDIT-M4-M5-INFRA.md` M4）。
4. **Webhook signing secrets**: migration 0037 stores only envelope ciphertext (`secret_ciphertext`/`secret_wrapped_key`/key id/version; legacy plaintext rows are dropped and subscriptions must be recreated). `WEBHOOK_SECRET_KEY_FILE` is the explicit **dev-only** local key-file provider (AES-256-GCM DEK + KEK; see `docs/AUDIT-M4-M5-INFRA.md` M5); production still needs KMS envelope encryption with a key separate from platform signing and worker-only decrypt IAM (M5).
5. **Per-lease certificate issuance/delivery**: the platform CA and automated issuance are not implemented (`IMPLEMENTATION.md` §12.1); `nodeagent` real mode requires manually placed lease certs.
6. **User/wallet provisioning**: no signup or wallet UI/API; a test host must seed wallets in SQL (section 7).
7. **Endpoint domain**: `api` uses the built-in default `ep.ql.example` with no env override; DNS/frps domains and certificates must match until `IMPLEMENTATION.md` §12.1 is resolved.
8. **Node registration**: only an internal service method exists, no admin API/CLI; test hosts insert into `nodes` in SQL (section 8.3). Pool deployments, which serve flow and plan contracts, also have only an internal method, and token sessions cannot be created without one.
9. **Other deferred items**: `reports/ask` defaults to a deterministic local model (real LLM pending `IMPLEMENTATION.md` §12.5), IM notifications are not wired, some retention/audit pruning policies are open (`IMPLEMENTATION.md` §12.6), and the external security review/pen test/compliance checklist (launch gate) is not complete.
10. **Rate limiting behind a proxy**: the `api` limits by TCP peer IP (240 requests and 10 link-code attempts per minute) and deliberately ignores `X-Forwarded-For`. Behind Nginx all clients share one allowance, and no environment variable changes it yet.
11. **Lessor payouts**: revenue is recorded, but a payout request on `/owner` is only stored; no money is sent.
12. **Sample data**: price lists, the machine catalog and market reference prices are built-in samples. User-submitted benchmarks are validated and recorded, not run by the platform.
13. **Launch-gate human-auth checklist**: production must serve the approval pages over HTTPS on the configured domain (`APP_BASE_URL` / `WEBAUTHN_RPID` / `WEBAUTHN_ORIGINS` must match the browser-visible host; the dev `localhost` binding is a development property, not a design limit). Linux desktop users need a FIDO2/WebAuthn security key (or a phone for cross-device verification) because the OS has no built-in passkey. The one-time recovery codes shown at registration are the only self-service path after a lost passkey (there is no TOTP/password fallback); before launch confirm users save them and exercise one full "lost passkey → recovery code → new passkey" flow.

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
| `api` | REST `/v1/*`、审批页面 `/link`、`/confirm/{id}`，可选 mTLS 节点控制通道 `/node/v1/*` | 必需 |
| `worker` | 计费、用量入账、续租、租约定时器、SLA、webhook、GC、账本校验等后台任务（基于 advisory lock，可多实例） | 必需 |
| Nginx（或 Caddy） | TLS 终止，反向代理到 `api`，SSE 不缓冲 | 推荐（公网/浏览器 passkey 必需 HTTPS） |
| `nodeagent` | GPU 节点数据面（可选）：mTLS 控制通道、vLLM supervisor、网关、frpc 隧道 | 仅在需要真实部署租约时 |
| `frps` | 区域内 SNI 透传隧道服务器 | 仅 `NODE_MODE=real` 时；当前仓库只提供 **dev-only** 配置 |
| `butler` / `mcp` | 在客户端机器或测试机上使用，不是服务端常驻进程 | 用于绑定/测试 |

## 2. 前置准备

以 Ubuntu 22.04/24.04 为例（需要 `sudo`）：

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates build-essential openssl nginx postgresql postgresql-client

# 确认 PostgreSQL 主版本为 16；如果发行版自带版本较旧，请使用 PGDG 仓库安装 postgresql-16
psql --version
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

创建运行用户和目录：

```bash
sudo useradd --system --create-home --home-dir /var/lib/compute-lease --shell /usr/sbin/nologin lease
sudo install -d -o lease -g lease -m 0750 /opt/compute-lease /opt/compute-lease/bin /var/lib/compute-lease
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
CREATE DATABASE compute_lease OWNER lease_owner;
SQL
```

> 测试机如 PostgreSQL 监听远程地址，请配置 `pg_hba.conf` 与 `listen_addresses`，生产/预发使用 TLS（`sslmode=require` 或 `verify-full`），不要把 5432 暴露公网。

### 3.2 以 owner 角色执行迁移

```bash
export DATABASE_OWNER_URL='postgres://lease_owner:<owner-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require'

/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status
```

### 3.3 创建 runtime 登录角色并授权

迁移 `0018_ledger_roles.sql` 会创建 `NOLOGIN` 组角色 `lease_app`（业务表可读写，`ledger_entries` 仅 `SELECT, INSERT`）。为 `api`/`worker` 创建登录角色并加入该组；同时补上 `audit_log`/`events` 的 `bigserial` 序列权限：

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

当前版本只有文件型 `FileSigner`（**仅限开发/测试**，生产需要 KMS/HSM，见 §12.2）。它会校验文件必须是普通文件、权限恰好 `0600`、内容为单个 Ed25519 PKCS#8 `PRIVATE KEY` PEM 块。

```bash
sudo -u lease openssl genpkey -algorithm ED25519 \
  -out /etc/compute-lease/keys/platform-signing-key.pem
sudo chmod 600 /etc/compute-lease/keys/platform-signing-key.pem
sudo chown lease:lease /etc/compute-lease/keys/platform-signing-key.pem
ls -l /etc/compute-lease/keys/platform-signing-key.pem   # 必须是 -rw-------
```

- 不要丢失或随意替换该密钥（它代表平台 lessor 签名身份）。
- 不要把该文件提交到仓库。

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

> 注意：URL 中的密码需要 URL 编码；命令里的 `<...>` 全部替换为真实值。

### 4.4 Worker 环境文件

创建 `/etc/compute-lease/worker.env`（权限 `0600 root:root`）：

```bash
sudo tee /etc/compute-lease/worker.env >/dev/null <<'EOF'
DATABASE_URL=postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
APP_BASE_URL=https://lease.example.com
ENDPOINT_DOMAIN=ep.ql.example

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
EOF
sudo chown root:root /etc/compute-lease/worker.env
sudo chmod 600 /etc/compute-lease/worker.env
```

> 当前 `api` 计算 endpoint URL 时默认使用内置域名 `ep.ql.example`（尚未通过 env 配置，见 §12.1）；测试机请保持 `ENDPOINT_DOMAIN=ep.ql.example` 与之一致，除非你同步修改代码。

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

先写入你使用的区域（当前区域目录支持 `cn-gd`、`cn-bj`、`us-east`、`us-west`、`sg`）：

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

当前没有管理 API/CLI，测试环境直接写 `nodes` 表（字段必须符合节点目录，例如 `cn-gd` 的 `dgx-spark-128g` 为 `same_city` / `platform`）：

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
VALUES ('nd_test_1', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform',
        'sha256:<客户端证书指纹>', 'available');
SQL
```

### 8.4 配置并启动 nodeagent

先在节点机器安装 `nodeagent`、`frpc`（v0.72.1）以及 Docker（`NODE_RUNTIME=docker` 时需要）。最小配置（`fake` 模式只验证控制通道/supervisor，不接网关和隧道）：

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
```

真实数据面（`NODE_MODE=real`）还需要：

- `NODE_RUNTIME=docker` 且设置 `NODE_VLLM_IMAGE=<vLLM 镜像>`
- `NODE_LEASE_CERT_DIR=<绝对路径>`：每个租约的 TLS 证书/私钥，按 `<lease-label>.crt` / `<lease-label>.key` 命名（`ls_ab12` → `ls-ab12`），域名格式 `<lease>.<region>.<endpoint-domain>`。**平台自动签发证书尚未实现（§12.1）**，测试时需要手工放入。
- `NODE_TUNNEL_CONFIG`、`NODE_TUNNEL_TOKEN_FILE`（绝对路径）、`NODE_TUNNEL_SERVER_ADDR`、`NODE_TUNNEL_SERVER_PORT`（默认 7000）、`NODE_TUNNEL_CA_FILE` 或 `NODE_TUNNEL_USE_SYSTEM_CA=true`、可选 `NODE_TUNNEL_SERVER_NAME`、`NODE_FRPC_BIN`（默认 `frpc`）、`NODE_ENDPOINT_DOMAIN`（默认 `ep.ql.example`）、`NODE_GATEWAY_ADDR`（默认 `127.0.0.1:0`）。
- frps 服务：仓库的 `deploy/dev/frps/frps.toml` + `docker-compose.yml` 只有 **dev-only 单租户共享 token** 配置（审计 M4）。生产需要每节点独立凭据、frps 插件校验 `customDomains` 归属、每区域 ≥2 实例，当前尚未实现。

### 8.5 认领节点（出租方）

节点所有者认领节点时，必须证明自己控制这台机器：在节点上用同一份环境变量运行 `nodeagent claim-code`，得到一次性认领码（15 分钟有效，只能用一次，重新申请会使旧码失效）：

```bash
sudo sh -c 'set -a; . /etc/compute-lease/nodeagent.env; exec /opt/compute-lease/bin/nodeagent claim-code'
```

然后由所有者的 agent 调用 `POST /v1/lessors/nodes/{node_id}/claim`，请求体为 `{"claim_code":"qnc_..."}`。认领码等同于密码，不要写入日志或工单。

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

# 5. 数据库迁移版本
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status

# 6. CLI 绑定与读接口
export BUTLER_API_URL='https://lease.example.com'
/opt/compute-lease/bin/butler auth whoami
/opt/compute-lease/bin/butler wallet get
/opt/compute-lease/bin/butler lease list
```

预期：API/worker 日志无报错；worker 启动日志包含各任务周期；`butler lease list` 正常返回 JSON；如启用了节点，worker 日志无 `ALERT ledger chain verification FAILED`，节点心跳正常。

## 10. 升级与日常运维

```bash
# 更新源码后重新构建
cd /opt/compute-lease/src
git pull
export PATH=/usr/local/go/bin:$PATH
for c in api worker butler nodeagent mcp; do
  sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease go build -trimpath -o "/opt/compute-lease/bin/$c" "./cmd/$c"
done

# 数据库迁移（使用 owner 角色，先备份）
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up

sudo systemctl restart compute-lease-api compute-lease-worker
```

- 备份：定期使用 `pg_dump`/`pg_basebackup`；账本是 append-only（数据库触发器禁止 UPDATE/DELETE/TRUNCATE），但 owner 角色仍应严格限制访问。
- 多个 `worker` 实例可同时运行（每个任务通过 PostgreSQL advisory lock 单活），但请确保它们连接同一个数据库并配置相同 `ENDPOINT_DOMAIN`。
- 日志通过 journald 收集；worker 检测到账本断链会输出 `ALERT ledger chain verification FAILED`，需告警。
- 轮换：`SESSION_SECRET` 轮换会让现有审批页会话失效；`PLATFORM_SIGNING_KEY_FILE` 不要随意轮换，否则历史合同的 lessor 签名身份会变化。生产必须改用 KMS/HSM（待实现）。
- 所有密钥/环境文件保持 `0600`，不要把 `mcp-http-token`、`qla_`/`qlr_`、`qht_`、`qlk_`、`qls_`、webhook secret 写入日志或提交到仓库。

## 11. 常见问题

- **API 启动报 `PLATFORM_SIGNING_KEY_FILE: ... permissions ... too open`**：文件权限必须是恰好 `0600` 且是普通文件（不能是符号链接）。
- **浏览器 passkey 注册/登录失败**：确认浏览器访问的是 HTTPS 域名且与 `APP_BASE_URL` 一致；检查 `WEBAUTHN_RPID`、`WEBAUTHN_ORIGINS`；`SECURE_COOKIES=true` 时纯 HTTP 无法保留会话。
- **CLI 报签名/401**：`PUBLIC_API_HOST` 必须是 CLI 实际访问的主机（含非默认端口），且 `BUTLER_API_URL` 必须是 `https://` 非 loopback 地址；CLI 凭据绑定到登录时的 API origin，换域名需重新 `butler auth login`。
- **绑定后审批页没有钱包**：当前没有钱包开通页面，需要按第 7 节先注册 passkey 得到用户，再为用户插入 `wallets` 行。
- **节点注册后心跳 401**：检查 `cert_fp` 是否为客户端证书 DER 的 `sha256:<64hex>`，证书是否由 API 配置的 client CA 签发，节点服务器名/SAN 是否匹配 `NODE_SERVER_NAME`，API 是否启用了 `NODE_CONTROL_ADDR`。
- **节点 real 模式报缺证书/隧道变量**：`NODE_MODE=real` 强制要求 `NODE_LEASE_CERT_DIR`、`NODE_TUNNEL_CONFIG`、`NODE_TUNNEL_TOKEN_FILE`、`NODE_TUNNEL_SERVER_ADDR` 和 CA 校验配置。

## 12. 已知限制（生产上线前必须解决/决策）

本指南当前验证的是测试机/预发部署；以下项目尚未具备生产条件：

1. **平台签名密钥**：只有 dev-only `FileSigner`；生产 KMS/HSM 尚未接入（`IMPLEMENTATION.md` §12.2）。
2. **支付通道**：真实支付 rail 未实现；`DEV_FAKE_PAYMENTS=true` 仅可用于测试，生产禁止。
3. **frps 多租户与高可用**：当前 dev 配置使用共享 `FRP_DEV_TOKEN`，任意持有者可认领任意 `customDomains`；生产需要每节点独立凭据、域归属校验插件、每区域 ≥2 实例和稳定 CA 证书（`docs/AUDIT-M4-M5-INFRA.md` M4）。
4. **Webhook 签名密钥**：`webhook_subscriptions.secret_key` 目前可直接从数据库读取用于 HMAC；生产需要独立 KMS 信封加密（M5）。
5. **per-lease 证书签发/投递**：平台 CA 与自动签发/投递未实现（§12.1）；`nodeagent` real 模式的租约证书需手工放置。
6. **用户/钱包开通**：没有注册/开户页面，需手工 SQL 初始化用户钱包（第 7 节）。
7. **Endpoint 域名**：`api` 内置默认 `ep.ql.example`，未通过 env 配置；DNS/frps 域名与证书需与之一致（§12.1）。
8. **节点注册**：只有内部 service 方法，没有管理 API/CLI；测试机通过 SQL 插入（第 8.3 节）。
9. **其他延期项**：`reports/ask` 默认本地确定性模型（真实 LLM 待 §12.5）、IM 通知未接入、部分保留期/审计清理策略未定（§12.6）、外部安全评审/渗透测试/区域合规检查未完成（launch gate）。

---

# English

## 1. Target architecture

| Process | Role | Required |
|---|---|---|
| PostgreSQL 16 | Single source of truth (ledger, leases, wallets, events, …) | Yes |
| `api` | REST `/v1/*`, approval pages `/link`, `/confirm/{id}`, optional mTLS node-control channel `/node/v1/*` | Yes |
| `worker` | Background jobs: billing, usage ingest, renewal, lease timers, SLA, webhooks, GC, ledger verification (advisory-locked; multiple instances allowed) | Yes |
| Nginx (or Caddy) | TLS termination and reverse proxy to `api`, unbuffered SSE | Recommended (HTTPS is required for browser passkeys) |
| `nodeagent` | Optional GPU-node data plane: mTLS control loop, vLLM supervisor, gateway, frpc tunnel | Only for deploying real leases |
| `frps` | In-region SNI-passthrough tunnel server | Only with `NODE_MODE=real`; the repo currently ships a **dev-only** config |
| `butler` / `mcp` | Client-side CLI / MCP server, not long-running server daemons | Used for binding and testing |

## 2. Prerequisites

For Ubuntu 22.04/24.04 (with `sudo`):

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates build-essential openssl nginx postgresql postgresql-client

# Verify PostgreSQL is version 16; on older Ubuntu releases add the PGDG repo and install postgresql-16
psql --version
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

Create the service user and directories:

```bash
sudo useradd --system --create-home --home-dir /var/lib/compute-lease --shell /usr/sbin/nologin lease
sudo install -d -o lease -g lease -m 0750 /opt/compute-lease /opt/compute-lease/bin /var/lib/compute-lease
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
CREATE DATABASE compute_lease OWNER lease_owner;
SQL
```

> If PostgreSQL listens on a remote interface, configure `pg_hba.conf` and `listen_addresses`, use TLS (`sslmode=require` or `verify-full`), and never expose 5432 to the public network.

### 3.2 Run migrations as the owner role

```bash
export DATABASE_OWNER_URL='postgres://lease_owner:<owner-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require'

/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status
```

### 3.3 Create the runtime login role and grants

Migration `0018_ledger_roles.sql` creates the `NOLOGIN` group role `lease_app` (full DML on business tables; only `SELECT, INSERT` on `ledger_entries`). Create a login role for `api`/`worker` in that group, and add the missing `bigserial` sequence grants needed for `audit_log`/`events` inserts:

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

This version only ships the file-based `FileSigner` (**development/testing only**; production needs KMS/HSM, see §12.2). It requires a regular file with exact mode `0600`, containing a single PKCS#8 `PRIVATE KEY` PEM block for an Ed25519 key.

```bash
sudo -u lease openssl genpkey -algorithm ED25519 \
  -out /etc/compute-lease/keys/platform-signing-key.pem
sudo chmod 600 /etc/compute-lease/keys/platform-signing-key.pem
sudo chown lease:lease /etc/compute-lease/keys/platform-signing-key.pem
ls -l /etc/compute-lease/keys/platform-signing-key.pem   # must be -rw-------
```

- Keep this key safe; it is the platform's lessor signing identity.
- Never commit the key file.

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

> URL-encode passwords inside the DSN and replace every `<...>` placeholder with real values.

### 4.4 Worker environment file

Create `/etc/compute-lease/worker.env` (mode `0600 root:root`):

```bash
sudo tee /etc/compute-lease/worker.env >/dev/null <<'EOF'
DATABASE_URL=postgres://lease_runtime:<runtime-url-encoded-password>@127.0.0.1:5432/compute_lease?sslmode=require
APP_BASE_URL=https://lease.example.com
ENDPOINT_DOMAIN=ep.ql.example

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
EOF
sudo chown root:root /etc/compute-lease/worker.env
sudo chmod 600 /etc/compute-lease/worker.env
```

> The `api` currently computes endpoint URLs with the built-in default domain `ep.ql.example` (not yet configurable by env; see §12.1). Keep `ENDPOINT_DOMAIN=ep.ql.example` on a test host unless you also change the code.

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

Insert the region you use (the catalog supports `cn-gd`, `cn-bj`, `us-east`, `us-west`, `sg`):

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

There is no admin API/CLI yet; on a test host insert the `nodes` row directly using a catalog-valid combination (`dgx-spark-128g` in `cn-gd` requires `same_city` / `platform`):

```bash
psql "$DATABASE_OWNER_URL" <<'SQL'
INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
VALUES ('nd_test_1', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform',
        'sha256:<client-cert-fingerprint>', 'available');
SQL
```

### 8.4 Configure and start nodeagent

Install `nodeagent`, `frpc` (v0.72.1), and Docker on the node (Docker is required for `NODE_RUNTIME=docker`). Minimal `fake` mode (control channel + supervisor smoke test; gateway/tunnel not wired):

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
```

For the real data plane (`NODE_MODE=real`) you additionally need:

- `NODE_RUNTIME=docker` and `NODE_VLLM_IMAGE=<vLLM image>`
- `NODE_LEASE_CERT_DIR=<absolute path>` containing per-lease TLS files named `<lease-label>.crt` / `<lease-label>.key` (`ls_ab12` → `ls-ab12`), for domains `<lease>.<region>.<endpoint-domain>`. **Automated platform-issued lease certificates are not implemented yet (§12.1)**; place them manually on a test host.
- `NODE_TUNNEL_CONFIG`, `NODE_TUNNEL_TOKEN_FILE` (absolute paths), `NODE_TUNNEL_SERVER_ADDR`, `NODE_TUNNEL_SERVER_PORT` (default 7000), `NODE_TUNNEL_CA_FILE` or `NODE_TUNNEL_USE_SYSTEM_CA=true`, optional `NODE_TUNNEL_SERVER_NAME`, `NODE_FRPC_BIN` (default `frpc`), `NODE_ENDPOINT_DOMAIN` (default `ep.ql.example`), `NODE_GATEWAY_ADDR` (default `127.0.0.1:0`).
- An frps server: the repository's `deploy/dev/frps/frps.toml` + `docker-compose.yml` is a **dev-only single-tenant shared-token** setup (audit M4). Production needs per-node credentials, an frps plugin authorizing `customDomains` per node, ≥2 instances per region, and a stable CA certificate — none of which exist yet.

### 8.5 Claim a node (lessors)

To claim a node, its owner must prove control of the machine: run `nodeagent claim-code` on the node with the same environment to get a one-time code (valid for 15 minutes, single use; asking again invalidates the previous code):

```bash
sudo sh -c 'set -a; . /etc/compute-lease/nodeagent.env; exec /opt/compute-lease/bin/nodeagent claim-code'
```

The owner's agent then calls `POST /v1/lessors/nodes/{node_id}/claim` with the body `{"claim_code":"qnc_..."}`. Treat the code like a password: keep it out of logs and tickets.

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

# 5. Migration version
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" status

# 6. CLI binding and read calls
export BUTLER_API_URL='https://lease.example.com'
/opt/compute-lease/bin/butler auth whoami
/opt/compute-lease/bin/butler wallet get
/opt/compute-lease/bin/butler lease list
```

Expected: API and worker logs show no errors; the worker startup log lists all job intervals; `butler lease list` returns JSON; if nodes are enabled, the worker logs do not show `ALERT ledger chain verification FAILED` and node heartbeats are healthy.

## 10. Upgrades and operations

```bash
# Rebuild after updating the source
cd /opt/compute-lease/src
git pull
export PATH=/usr/local/go/bin:$PATH
for c in api worker butler nodeagent mcp; do
  sudo -u lease env PATH="$PATH" HOME=/var/lib/compute-lease go build -trimpath -o "/opt/compute-lease/bin/$c" "./cmd/$c"
done

# Database migrations (owner role; back up first)
/opt/compute-lease/bin/goose -dir /opt/compute-lease/src/db/migrations \
  postgres "$DATABASE_OWNER_URL" up

sudo systemctl restart compute-lease-api compute-lease-worker
```

- Control-plane-first upgrade (B5-03 request outcomes): update and restart the control plane (`api`) before any `nodeagent`. The control plane rejects unknown JSON fields, so an older `api` refuses a newer node agent's `POST /node/v1/request-outcomes` reports until the control plane is updated.
- Backups: use `pg_dump`/`pg_basebackup` regularly. The ledger is append-only (database triggers reject `UPDATE`/`DELETE`/`TRUNCATE`), but owner-role access must still be restricted.
- Multiple `worker` instances can run concurrently (each job uses a PostgreSQL advisory lock); ensure they share the same database and `ENDPOINT_DOMAIN`.
- Collect logs via journald; alert on `ALERT ledger chain verification FAILED`.
- Rotating `SESSION_SECRET` invalidates existing approval-page sessions; do not casually rotate `PLATFORM_SIGNING_KEY_FILE` (it is the lessor signing identity). Production must move to KMS/HSM (not implemented).
- Keep keys and env files `0600`; never log or commit `mcp-http-token`, `qla_`/`qlr_`, `qht_`, `qlk_`, `qls_`, or webhook secrets.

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

`prompt_seed_file` must contain non-empty random bytes (keep it `0600`). Run the prober on a small host with network access to the region's endpoint URLs and the database:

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
- **Node real mode complains about missing certs/tunnel settings**: `NODE_MODE=real` requires `NODE_LEASE_CERT_DIR`, `NODE_TUNNEL_CONFIG`, `NODE_TUNNEL_TOKEN_FILE`, `NODE_TUNNEL_SERVER_ADDR`, and `NODE_TUNNEL_CA_FILE` or `NODE_TUNNEL_USE_SYSTEM_CA=true`.

## 12. Known limitations / before production

This guide is validated for test/staging hosts. The following are not production-ready yet:

1. **Platform signing key**: only the dev-only `FileSigner`; production KMS/HSM is not integrated (`IMPLEMENTATION.md` §12.2).
2. **Payment rails**: real rails are stubbed; `DEV_FAKE_PAYMENTS=true` is test-only and must never be enabled in production.
3. **frps multi-tenancy and HA**: the dev config uses a shared `FRP_DEV_TOKEN` and any holder can claim any `customDomains`; production needs per-node credentials, a domain-authorization plugin, ≥2 instances per region, and a stable CA certificate (`docs/AUDIT-M4-M5-INFRA.md` M4).
4. **Webhook signing secrets**: `webhook_subscriptions.secret_key` is stored retrievably for HMAC; production needs KMS envelope encryption with a separate key (M5).
5. **Per-lease certificate issuance/delivery**: the platform CA and automated issuance are not implemented (§12.1); `nodeagent` real mode requires manually placed lease certs.
6. **User/wallet provisioning**: no signup or wallet UI/API; a test host must seed wallets in SQL (section 7).
7. **Endpoint domain**: `api` uses the built-in default `ep.ql.example` with no env override; DNS/frps domains and certificates must match until §12.1 is resolved.
8. **Node registration**: only an internal service method exists, no admin API/CLI; test hosts insert into `nodes` in SQL (section 8.3).
9. **Other deferred items**: `reports/ask` defaults to a deterministic local model (real LLM pending §12.5), IM notifications are not wired, some retention/audit pruning policies are open (§12.6), and the external security review/pen test/compliance checklist (launch gate) is not complete.

# 交接检查点 / Checkpoint

| | |
| --- | --- |
| 保存时间 | 2026-12-22T11:05+08:00 |
| HEAD | e16820426698cc |
| 工作区 | 有未提交改动：`DEPLOYMENT.md`（owner 本人的实质编辑，勿提交）；32 个 `.go` 文件是 autocrlf 纯 CRLF 幻影（`git diff --ignore-cr-at-eol` 下无内容差异，仅 DEPLOYMENT.md 有）；15 个未跟踪文件（`docs/` 研究文档/计划、`tmp_manualtest/`，owner 的） |
| 单元测试 | `go test -skip '^Test(Int_|Sec_)' ./...` 实跑 → 48 包 ok，0 FAIL；`make test-sec` 本会话实跑 exit 0（e168204 是 docs-only） |

## 1. 手头这一步

- **目标**：无进行中任务。B5-LEDGER-FIX 已修复、上线、经 owner 手工验证；PROGRESS.md 已完整更新（任务表 B5-08 blocked 行 + Current status 2026-12-22 长条目，见 `docs/PROGRESS.md`）。
- **验收**：明天 2026-12-23 18:00（北京时间）后做结算核验：两份 1 天租约（08:47 / 09:40 UTC 到期）→ `expiring` + 续签确认项（renewal 模式 `ask`）；holds 由 open 变 captured/closed；ledger 新增 `billing.*` 行且链连续；旧钱包 `w_manual_bd725c47` 余额 < 862.00。
- **进度**：修复/部署/owner 手工测试/进度文档全部完成；GitHub 与服务器均已同步（服务器源码 clone 在 afe71b8，本 checkpoint 提交后差 1 个 docs 提交）。

## 2. 试过并否决的

| 方案 | 为什么否决 |
| --- | --- |
| 给 `lease_app` 补授 `ledger_entries` 的 UPDATE 权限（让 `FOR UPDATE` 能用） | 破坏 0018 迁移的 append-only 姿势与 `tests/migrations_test.go` 的权限 pin；真正的串行器是 `LockLedgerRegion` advisory 事务锁（同事务、尾读前获取）+ `(region_id, seq)` 主键 fail-closed 兜底，行锁本不需要 |
| `git bundle create` 用短 SHA 或范围（`9512f07..afe71b8`、`afe71b8 --not 9512f07`） | 本机 git 2.52 一律报 "Refusing to create empty bundle"（相对路径可、TEMP 绝对路径失败的表象已排除，就是 SHA 解析问题）；用分支名 `main` 或 `HEAD` 正常 |
| 从 bundle `fetch` 直接进已检出分支（`main:main`） | 远端新版 git 拒绝（refusing to fetch into checked-out branch）；改 fetch 到临时 ref + `merge --ff-only` |
| 共享单一远程 DB 跑全量 `make test-int` 作为本地验收门 | 不具备代表性（全局 tick 扫全库 → fixture 互染；e2e 需要 Docker；sla 包 600s 超时）。本地门 = 每包 fresh DB + 干净 HEAD 基线对照（HEAD 失败集是修复版的超集 → 零新失败）；完整套件仍归 CI |

## 3. 卡住的决策

| 编号 | 问题 | 在等谁 |
| --- | --- | --- |
| B5-08 | STOP 门：owner ≥7 天私有跑分（`PERF_ENABLED=on`）+ 5 %/99 %/15 min 参数拍板；前提是先有 ≥1 台模型服务节点（现 0 台） | Owner |
| B5-11 提前 | 声明依赖只有 B5-07（已完成），但 build file 要求按序推进，B5-08 是 STOP；是否提前开工需 owner 豁免 | Owner（2026-12-22 答"先等一下"） |
| B2/B3/B4 审查 | 三个批次的独立 security-reviewer 全量审查仍欠（当时无 subagent 环境；现已可用） | Owner/Controller |
| AUTH-X | 人工认证（passkey）跨平台边界：是否加非 passkey 人工 fallback（headless 场景）、是否加 passkey 丢失恢复。Owner 明确指定由下个会话研讨并决策（本会话不做） | Owner（下个会话） |

## 4. 下一步

```powershell
# 1. 重启隧道（上一会话的后台隧道可能已停；等价：ssh -N -L 18080:127.0.0.1:18080 -L 15432:127.0.0.1:5432 szl@192.168.3.109）
python C:\Users\Admin\AppData\Local\Temp\opencode\ssh_tunnel_bg.py

# 2. 明天 18:00（北京时间）后核验结算（helper ssh_exec.py / ssh_run.py 同目录；DB: 127.0.0.1:15432, lease_owner, compute_lease）
docker exec -i smartlease-postgres psql -U lease_owner -d compute_lease -c "SELECT id, state FROM leases ORDER BY created_at;"
docker exec -i smartlease-postgres psql -U lease_owner -d compute_lease -c "SELECT id, lease_id, amount, currency, status, captured FROM holds;"
docker exec -i smartlease-postgres psql -U lease_owner -d compute_lease -c "SELECT seq, kind, ref_id FROM ledger_entries ORDER BY seq;"
docker exec -i smartlease-postgres psql -U lease_owner -d compute_lease -c "SELECT id, balance, held FROM wallets;"
```

逐字段预期值在 `docs/PROGRESS.md` "Current status" 的 **2026-12-22 — … Settlement watch** 条目。续签确认页 `/confirm/{confirmation_id}` 可人工审批/拒绝。注意：butler 本地凭据已绑定新 agent（browser-demo，钱包 `w_demo_bd725c48`）——`butler wallet get` 显示新钱包，不是被结算的那个。

## 5. 本次会话未解决的疑问

- `afe71b8` 的 CI（完整 `make test-int`，含 B2/B3/B4/B5 全部 CI-gated 测试）结果未确认——本地无 Docker 跑不了，下次会话看一眼 GitHub Actions。
- 服务器源码 clone 停在 `afe71b8`（`e168204` 是 docs-only，可不同步；要同步就 `git fetch origin && git merge --ff-only`）。
- GitHub push 失败（2026-12-22 本机连不上 github.com:443）：origin/main 停在 `afe71b8`，本地领先 2 个 docs-only 提交。下个会话先 `git push origin main`。

## 6. AUTH-X：认证跨平台边界 —— 交接给下个会话研讨决策（Owner 指定，本会话不处理）

**起因**：Owner 问"客户不是 Windows 而是 Mac/Linux，passkey 认证是否过于狭隘"。本会话只做了代码勘查（结论供下个会话直接使用，不必重查），未做任何决定、未写任何代码。

**已勘查的事实（2026-12-22，代码证据）：**

- `internal/approval/service.go:129-142`：WebAuthn 配置 = `ResidentKey: Required` + `UserVerification: Required` + `PreferNoAttestation`，**未设 `authenticatorAttachment: platform`** → 服务器接受任意认证器（系统内置 / USB 安全密钥 / 手机）。协议层（W3C WebAuthn）本身跨平台：Windows Hello、macOS Touch ID、iOS/Android 生物识别都是一等支持；Linux 桌面是弱项（平台内置认证器支持有限），但可走 USB 安全密钥或手机跨设备。
- RPID 从 `APP_BASE_URL` 派生（`cmd/api/server.go:293-294`）：dev 部署 = `localhost`（109 是 HTTP 无 TLS 所致）；生产 = 真实域名（DEPLOYMENT.md 已要求 Nginx HTTPS 终结）。"localhost 绑定"是开发环境属性，不是设计限制。
- agent 侧（butler Ed25519 签名）与 OS 无关，绑的是 API 地址不是操作系统。
- `passkeys` 表（0001）支持一个用户多个凭据（登录校验全部）；但添加新凭据需已登录状态 → 丢唯一设备且登不进去时无自助恢复路径。

**待决策项（与 Owner 研讨后写入 DECISIONS.md，拍板前不开任务）：**

1. 是否加非 passkey 的人工认证 fallback（如 TOTP）——取决于客户画像是否含"纯 headless、无浏览器、不带安全密钥"的运维场景。
2. 是否加 passkey 丢失的账户恢复路径。
3. （可选，低风险）DEPLOYMENT.md 上线清单补一条 launch-gate：生产 HTTPS + RPID 域名 + Linux 用户建议配置 USB 安全密钥。

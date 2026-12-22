# 交接检查点 / Checkpoint

| | |
| --- | --- |
| 保存时间 | 2026-12-22T12:10+08:00 |
| HEAD | 41b6ba6（本文件提交后的 ck-save 提交在其上） |
| 工作区 | 除本文件外干净；`DEPLOYMENT.md` 是 owner 本人的未提交编辑（勿提交）；32 个 `.go` 是 autocrlf 纯 CRLF 幻影（`git diff --ignore-cr-at-eol` 下无差异） |
| 单元测试 | `go test -skip '^Test(Int_|Sec_)' ./...` 实跑 → 48 包 ok，0 FAIL（2026-12-22，e168204 树；其后提交均为 docs-only） |

## 1. 手头这一步

- **目标**：无进行中任务。Owner 已裁决全部挂起事项（2026-12-22，DECISIONS.md 新增 4 行），下个会话按下面第 4 节的队列开工，不需要再等决策。
- **验收（最近的一个）**：2026-12-23 18:00（北京时间）后核验 192.168.3.109 上两份 1 天租约——**修正后的预期（owner 代码审查 + 本会话代码核实）**：两份租约从未开始（0 节点）→ 都停在 `signed`、2 笔 hold open、138 CNY held、钱包 862.00、无 `billing.*` 行（`db/queries/lease.sql:177-192` signed-expired 清扫只覆盖 short slot；`renewal.evaluate` 只列 `active`）。核验后实施 `B5-LEASE-EXPIRE` 规则并部署，worker 应把两份租约解析为 `failed` + hold 全释放 + 钱包回到 1000.00。

## 2. 试过并否决的

| 方案 | 为什么否决 |
| --- | --- |
| 给 `lease_app` 补授 `ledger_entries` 的 UPDATE 权限（让 `FOR UPDATE` 能用） | 破坏 0018 迁移的 append-only 姿势与 `tests/migrations_test.go` 的权限 pin；真正的串行器是 `LockLedgerRegion` advisory 事务锁 + `(region_id, seq)` 主键 fail-closed 兜底，行锁本不需要 |
| `git bundle create` 用短 SHA 或范围 | 本机 git 2.52 一律 "Refusing to create empty bundle"；用分支名 `main` 或 `HEAD` 正常 |
| 从 bundle `fetch` 直接进已检出分支 | 远端新版 git 拒绝；改 fetch 到临时 ref + `merge --ff-only` |
| 共享单一远程 DB 跑全量 `make test-int` 作为本地验收门 | 不具备代表性（全局 tick 扫全库互染 fixture；e2e 需 Docker）。本地门 = 每包 fresh DB + 干净 HEAD 基线对照（HEAD 失败集 ⊇ 修复版）；完整套件归 CI |
| 期望"从未开始的 signed 租约到期后自动结算/转 expiring" | 不成立（代码核实）：只覆盖 short slot 的清扫 + 只列 `active` 的 renewal.evaluate；day-based signed 过期无任何处理路径 → 已转为 `B5-LEASE-EXPIRE` 修复任务 |

## 3. 卡住的决策

**无**——owner 2026-12-22 已全部裁决（DECISIONS.md 4 行，2026-12-22 日期）：

- **B5-08 搁置**，直到 ≥2 家竞争 provider 服务同一 recipe（单节点测不了 5% tie gap）；之前保持 v2026-12-1（5 %/99 %/15 min）；B5-09 保持 blocked
- **B5-11 批准提前开工**，但排在安全审查之后（豁免 build file 按序规则，仅此一个任务）
- **安全审查**：先做，顺序 B3 → B2 → B4，外加 B5-03、B5-06（两者无审查记录），**用强模型**
- **AUTH-X**：不加 TOTP；passkey 丢失恢复是真实客户上线前的必做项；DEPLOYMENT.md 上线清单加一条（生产 HTTPS + RPID 域名 + Linux 用户配安全密钥）

## 4. 下一步（按此顺序）

```bash
# 0. 推文档提交（2026-12-22 本机连不上 github.com:443；origin 停在 afe71b8，本地领先 4 个 docs 提交）
git push origin main

# 1. 明天 18:00（北京时间）后核验两份租约的活库状态（helper ssh_exec.py/ssh_run.py 在 C:\Users\Admin\AppData\Local\Temp\opencode\；隧道先重启：python ...\ssh_tunnel_bg.py；DB: 127.0.0.1:15432, lease_owner, compute_lease）
SELECT id, state, period_end FROM leases ORDER BY created_at;          -- 预期: 两份 signed
SELECT id, lease_id, amount, currency, status FROM holds;              -- 预期: 2 笔 open 共 138
SELECT seq, kind, ref_id FROM ledger_entries ORDER BY seq;             -- 预期: 仍只有 2 条 lease.signed
SELECT id, balance, held FROM wallets WHERE id='w_manual_bd725c47';    -- 预期: 862.00 / 138.00
```

2. **`B5-LEASE-EXPIRE`**（PROGRESS 任务行 + DECISIONS 2026-12-22 有完整裁决）：从未开始的 day-based 租约过 `period_end` → `failed (scheduling_fail)` + hold 全释放 + `billing.released` 账本行；仿 `failSignedExpiredSlot`（`internal/lease/renewal.go:1628-1694`）；先写测试（CI-gated int + 纯单测），money 改动 → security-reviewer（强模型）；**在任何节点接入之前**部署到 109，观察 worker 把两份租约解析掉（钱包回 1000.00）。
3. **安全审查（强模型）**：整批 `security-reviewer`，顺序 **B3 → B2 → B4**，再加 **B5-03**（gateway + 控制通道）、**B5-06**（openapi + session + butler）。发现 HIGH/MEDIUM 先修，结论记 DECISIONS。范围参照各批 PROGRESS 行的 "Concerns" 段（B2-10/B3-10/B4-05 已列明欠账边界）。
4. **B5-11**（合同审计轨迹 + 保存选路）：按 `docs/PERFORMANCE-BILLBOARD-BUILD.md` §9 B5-11 + §7.1-7.4/7.6/8.1 执行（迁移 0034、`internal/routelog` 合同半、`route_preferences`、3 个路由、SI-44）；审查之后开工。
5. **AUTH-X 实施项**（上线真实客户前）：passkey 丢失的恢复流程（设计+实现，属人工认证面 → 需要 security-reviewer）；DEPLOYMENT.md 上线清单加 launch-gate 行（生产 HTTPS + RPID 域名 + Linux 安全密钥指引）。
6. **B5-08 保持搁置**，直到 owner 接入 ≥2 家竞争 provider（同一 recipe）。
7. 顺手确认 `afe71b8` 的 GitHub Actions CI（完整 `make test-int`，本地无 Docker 跑不了）是否绿。

## 5. 本次会话未解决的疑问

- GitHub push 失败（本机网络）：origin/main 停在 `afe71b8`；本地领先 4 个提交（e168204 进度文档、d26b4f9 + 41b6ba6 检查点、本 ck-save 提交），全部 docs-only，不影响服务器。
- 服务器源码 clone 停在 `afe71b8`（docs-only 落后，可不同步；要同步 `git fetch origin && git merge --ff-only`）。
- 192.168.3.109 上 butler 凭据绑在 browser-demo agent（钱包 `w_demo_bd725c48`）——被结算观察的是旧 agent 的 `w_manual_bd725c47`，两者别混。

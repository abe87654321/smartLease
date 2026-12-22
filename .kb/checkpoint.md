# 交接检查点 / Checkpoint

| | |
| --- | --- |
| 保存时间 | 2026-12-22 22:10+08:00（近似） |
| HEAD | a1ee71b |
| 工作区 | 32+ 个 `.go` 是 autocrlf 纯 CRLF 幻影（`git diff --ignore-cr-at-eol` 无差异）；`DEPLOYMENT.md` 已提交（bd053fd）；`docs/PERFORMANCE-BILLBOARD-BUILD.md` 与 v1.2 proposal/B0-B4 plans 已提交；仍有意保留未跟踪：`docs/RESEARCH-*.md`、`docs/smartLease-architecture/`、两份 PDF、`tmp_manualtest/` |
| 本地门禁 | gofmt / go vet / staticcheck / unit（跳过 Int/Sec）/ `tests/security` / compile-all 全绿；新增 int 测试已在全新远端 PG15 临时库实跑通过 |

## 1. 手头这一步

- **队列第 3→7 项 + 非任务表收尾项已完成**；无进行中任务。
  - 已有：`700ed21` B5-LEASE-EXPIRE、`f3e1866` B4-SEC-FIX、`9557f76` B5-03-SEC-FIX、`0c6a674` B5-11、`9855f97` AUTH-X。
  - 本次收尾提交：`bd053fd` 提交 DEPLOYMENT.md（含 AUTH-X 上线清单第 13 条）；`9c14c70` 迁移头断言 35；`b536b50` 补交 sqlc models；`9fc9b83` B3-SEC-FIX（替换节点排除退役/自用 drain 节点 + int 测试）；`2dcc55e` B5-LEASE-EXPIRE pickup 测试先种 region；`b087af2` B5-06-SEC-FIX（prober 强制 https、seed ≥32 字节、按各 identity pool key 交集过滤目标 + 测试/文档）；`1f377b3` B5-03-SEC-FOLLOWUP（outcome 10 分钟过去窗口守卫 + 补测 + streaming 语义裁定）；`e85ec46` AUTH-X-SEC-FOLLOWUP（失败恢复尝试 ops 日志，不记 code/user/WebAuthn）；`ce635ea` B2/B4-SEC-FOLLOWUP（真实 hard_stop ingest → DesiredState → gateway 429 无 batch 端到端 int 测试）；`7a71da2`/`4962086` 提交 B5 build 文件与 v1.2 proposal/plans；`a1ee71b` recover/finish ops log 测试 + 记录后续安全审查结论。
- **待办（最近）**：`B5-LEASE-EXPIRE` 尚未部署到 192.168.3.109；2026-12-23 18:00 CST 后先核验两份 1 天租约（预期仍 `signed`、2 笔 hold open、138 CNY held、钱包 `w_manual_bd725c47` 862.00、无 `billing.*` 行），然后部署当前 main（含 `9855f97` 及后续修复）到 109：control-plane（api/worker/prober）先于 nodeagent，且在任何节点接入前；观察 worker 把两份租约解析为 `failed` + hold 全释放 + 钱包 1000.00。
- **CI**：`2dcc55e`（run 51074647503）、`7a71da2`（run 51075460854）、`4962086`（run 51075657730）均 **success**；推送 `a1ee71b` 与本 checkpoint 提交后需确认最新 run 绿。之前失败 run 是 `bd053fd` 的迁移头断言（已由 `9c14c70` 修）和 `9c14c70` 的 pickup 测试 region FK（已由 `2dcc55e` 修）。

## 2. 安全审查结论（全部记入 DECISIONS 2026-12-22）

- **B3 整批**: PASS WITH FINDINGS，1 LOW（已由 `9fc9b83` 修复：替换节点排除 active retirement 与 self_use drain 节点，延长 outage int 测试）。
- **B2 整批**: PASS WITH FINDINGS，1 LOW（OpenAPI `TokenContract` 保证期字段 `number`/float32 受 A0 响应形状冻结限制，需 owner/API 版本决定；已记录）+ 共享 DB 端到端测试缺口已由 `ce635ea` 关闭。
- **B4 整批**: PASS WITH FINDINGS，1 MEDIUM（已修 `f3e1866`）+ 2 LOW（422 注释已修；DataClass 调用点 pin 为条件性后续——目前合约无 data-class 字段，已在 DECISIONS 裁定记录）。
- **B5-03**: PASS WITH FINDINGS，1 MEDIUM（已修 `9557f76`）+ 4 LOW（已修/记录；`1f377b3` 加 10 分钟过去窗口守卫、补测试并裁定 streaming omitempty 语义）。
- **B5-06**: PASS WITH FINDINGS，3 LOW（`b087af2` 全部修复：https NodeURL、seed ≥32B、目标按 pool key 过滤 + 补测）。
- **B5-11**: PASS WITH FINDINGS，3 LOW（2 个已修：offer 校验用 variant provider map、locked no-op/stale-version/auto refusal；1 个 down 迁移折叠记录）+ 补测。
- **AUTH-X**: PASS WITH FINDINGS，4 LOW（并发 regenerate 用户行锁已修 + 并发 consume/隔离测试；`e85ec46`/`a1ee71b` 补失败恢复 ops 日志并测试 begin+finish 不泄漏 code/body；恢复码无过期仍需 owner 决策、持有效码=账号访问 by design 记录）。
- **本次收尾 diff 复审**（`9855f97..HEAD`）: PASS WITH FINDINGS（4 LOW，无 HIGH/MEDIUM）；LOW 1（recover/finish ops log 测试）已在 `a1ee71b` 修复；其余 3 条为静态 pin 约定/证据窗口边界/drain tick 边界，已记录。

## 3. 试过并否决的

| 方案 | 为什么否决 |
| --- | --- |
| 给 `lease_app` 补授 `ledger_entries` 的 UPDATE 权限 | 破坏 0018 迁移的 append-only 姿势与 `tests/migrations_test.go` 的权限 pin；已由 `B5-LEDGER-FIX` 改为去掉 `FOR UPDATE` 尾读 |
| `B5-08` 现在做 7 天私测 | 单 provider 无法验证 5% tie-gap；owner 已搁置，等 ≥2 家竞争 provider |
| AUTH-X 用 TOTP/密码/邮箱后备 | owner 明确否决；恢复码只授权注册新 passkey，不是第二登录因素 |
| 把 `route_preferences` 的 offer 校验绑在 router 当前可用 catalog | 会让 lessor 暂停/节点退役后连改 fallback 都被 400 "new contract needed" 拒绝；改为 variant provider map（所有部署） |
| 迁移测试在共享远端集群上跑完整 down-to-0 | 0018 的 `DROP ROLE lease_app` 受集群级其他库（生产 `compute_lease`）依赖影响；CI fresh container 已绿 |
| 给 AUTH-X 恢复码直接加过期时长 | 属于产品行为，需 owner 决策；未擅自发明 |

## 4. 下一步（按优先级）

1. 确认推送 `a1ee71b` 与本 checkpoint 提交后的最新 GitHub Actions run 为 success；若失败按日志修复。
2. 2026-12-23 18:00 CST 后按 §1 核验 109 活库两份租约，然后部署当前 main 到 109（api/worker/prober 重建，保留 .bak 回滚；先不要接节点），观察 `lease.timers` 把两份 signed day lease 解析为 failed + hold 全释放 + 钱包 1000.00。
3. `B5-08` 保持 blocked；`B5-09` 及依赖任务 blocked。
4. 后续可选：B5-12（sessions follow choice）需先获 owner 解除 B5-08 hold；B5-13/14/15/16 按 build file。
5. 待 owner 决策：AUTH-X 恢复码过期策略；B2 OpenAPI TokenContract float32 精确字符串镜像/下一 API 版本。B4 DataClass call-site pin 等合约引入 data-class 字段时再做。剩余未决产品项仍见 PROGRESS 末尾 Deferred follow-ups。

## 5. 本次会话未解决的疑问

- 远端临时测试库 `lease_followup`、`lease_followup2` 已删除，本地 SSH 隧道仍可用于下次核验。
- 未跟踪的 `docs/RESEARCH-*.md`、`docs/smartLease-architecture/`、两份 PDF、`tmp_manualtest/` 未提交（其中 research/architecture/PDF 是否纳入版本库待 owner 决定；`tmp_manualtest` 是临时目录）。
- 共享远端 Postgres 15 跑完整 `TestInt_Migrations0001UpDown` 仍在 0018 `DROP ROLE lease_app` 受集群其他库依赖影响；CI fresh Postgres 16 已完整通过。
- 192.168.3.109 上 butler 凭据绑在 browser-demo agent（钱包 `w_demo_bd725c48`）——被结算观察的是旧 agent 的 `w_manual_bd725c47`，两者别混。

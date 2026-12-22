# 交接检查点 / Checkpoint

| | |
| --- | --- |
| 保存时间 | 2026-12-22 16:30+08:00（近似） |
| HEAD | 9855f97 |
| 工作区 | `DEPLOYMENT.md` 是 owner 本人的未提交编辑（含本次按裁决加入的 AUTH-X 上线清单第 13 条；勿提交）；32+ 个 `.go` 是 autocrlf 纯 CRLF 幻影（`git diff --ignore-cr-at-eol` 下无差异）；未跟踪 docs/tmp_manualtest 仍存在 |
| 本地门禁 | 本次各提交前均实跑 gofmt / go vet / staticcheck / unit（跳过 Int/Sec）/ `tests/security` / compile-all 绿 |

## 1. 手头这一步

- **目标**：队列第 3→7 项已完成；无进行中任务。
  - `700ed21` B5-LEASE-EXPIRE（代码完成；**待部署与实库核验**）
  - `f3e1866` B4-SEC-FIX（修复 B4 安全审查 MEDIUM：所有 agent C-6 benchmark 提交标 `source=owner`，B5-02 过滤排除所有 agent 提交；并记录 B3/B2/B4 整批安全审查）
  - `9557f76` B5-03-SEC-FIX（修复 B5-03 MEDIUM：流式已解析 usage 帧后非 EOF 结束仍计费；emit 失败记 broken；并记录 B5-03 安全审查）
  - `0c6a674` B5-11（合同路由轨迹 + 保存选路；迁移 0034；含安全审查修复；记录 B5-06 安全审查）
  - `9855f97` AUTH-X（丢失 passkey 恢复码流程 + 迁移 0035；security-reviewer PASS WITH FINDINGS 1 LOW 已修；记录审查）
- **待办（最近）**：`B5-LEASE-EXPIRE` 尚未部署到 192.168.3.109；2026-12-23 18:00 CST 后先核验两份 1 天租约（预期仍 `signed`、2 笔 hold open、138 CNY held、钱包 `w_manual_bd725c47` 862.00、无 `billing.*` 行），**然后部署 `700ed21`（及后续 4 个提交）并观察 worker 把两份租约解析为 `failed` + hold 释放 + 钱包 1000.00**。部署顺序：control-plane 先于 nodeagent，且在任何节点接入前。
- **CI**：`afe71b8` 的 GitHub Actions run 51040706904 **success**；`c78c4cc` run 51047136219 **success**（已确认队列第 7 项）。本地 5 个新提交 **尚未推送**：`git push origin main` 本机报 DNS/连接重置（`Unable to resolve host` / `Connection was reset`），origin 仍停在 `c78c4cc`；网络恢复后推送会触发最新 CI（含 B5-11/AUTH-X 的 int 测试）。

## 2. 本次安全审查结论（全部记入 DECISIONS 2026-12-22）

- **B3 整批** (`f453fe4..926ef47`): PASS WITH FINDINGS，1 LOW（`FindReplacementNodeForOutage` 可选到未来退役/自用 drain 节点；记录未修）。
- **B2 整批** (`26f0f26..f453fe4`): PASS WITH FINDINGS，1 LOW（OpenAPI `TokenContract` 保证期字段仍 `number`/float32；已跟踪 B4-05(3)）+ 1 测试缺口记录。
- **B4 整批** (`926ef47..e342d92`): PASS WITH FINDINGS，1 MEDIUM（已修 `f3e1866`）+ 2 LOW（422 注释已修；token session DataClass 调用点 pin 记录）。
- **B5-03** (`0763f5f`+`9512f07`): PASS WITH FINDINGS，1 MEDIUM（已修 `9557f76`）+ 4 LOW（2 个已修/记录；past-window、streaming false-vs-NULL 记录）。
- **B5-06** (`3798bcb`): PASS WITH FINDINGS，3 LOW（https NodeURL 防御、seed ≥32B、prober 目标过滤）记录未修。
- **B5-11**: PASS WITH FINDINGS，3 LOW（2 个已修：offer 校验用 variant provider map、locked no-op/stale-version/auto refusal；1 个 down 迁移折叠记录）+ 补测。
- **AUTH-X**: PASS WITH FINDINGS，4 LOW（并发 regenerate 用户行锁已修 + 并发 consume/隔离测试；失败尝试无 ops 日志、恢复码无过期、持有效码=账号访问 by design 记录）。

## 3. 试过并否决的

| 方案 | 为什么否决 |
| --- | --- |
| 给 `lease_app` 补授 `ledger_entries` 的 UPDATE 权限 | 破坏 0018 迁移的 append-only 姿势与 `tests/migrations_test.go` 的权限 pin；已由 `B5-LEDGER-FIX` 改为去掉 `FOR UPDATE` 尾读 |
| `B5-08` 现在做 7 天私测 | 单 provider 无法验证 5% tie-gap；owner 已搁置，等 ≥2 家竞争 provider |
| AUTH-X 用 TOTP/密码/邮箱后备 | owner 明确否决；恢复码只授权注册新 passkey，不是第二登录因素 |
| 把 `route_preferences` 的 offer 校验绑在 router 当前可用 catalog | 会让 lessor 暂停/节点退役后连改 fallback 都被 400 "new contract needed" 拒绝；改为 variant provider map（所有部署） |
| 迁移测试在共享远端集群上跑完整 down-to-0 | 0018 的 `DROP ROLE lease_app` 受集群级其他库（生产 `compute_lease`）依赖影响；环境限制，CI fresh container 是门 |

## 4. 下一步（按优先级）

1. 网络恢复后 `git push origin main`（本地领先 5 个提交：`700ed21 f3e1866 9557f76 0c6a674 9855f97`）；确认新 CI 绿。若仍失败记录即可。
2. 2026-12-23 18:00 CST 后按 §1 核验 109 活库两份租约，然后部署 `9855f97` 树到 109（api/worker/prober 重建，保留 .bak 回滚；先不要接节点），观察 `lease.timers` 把两份 signed day lease 解析为 failed + hold 全释放 + 钱包 1000.00。
3. `B5-08` 保持 blocked；`B5-09` 及依赖任务 blocked。
4. 后续可选：B5-12（sessions follow choice）需先获 owner 解除 B5-08 hold；B5-13/14/15/16 按 build file。
5. AUTH-X 记录的 LOW 可选跟进：恢复码过期策略、失败恢复尝试 ops 日志；B5-06 LOW：prober https/enforce seed ≥32B/target filtering；B2/B4/B3 记录的低项。

## 5. 本次会话未解决的疑问

- `git push` 网络失败（DNS/连接重置），本地 5 提交未上 GitHub，最新 CI 未跑；`afe71b8` 与 `c78c4cc` 已确认绿。
- `DEPLOYMENT.md` 的 AUTH-X 上线清单第 13 条只存在于 owner 未提交工作副本（按 checkpoint 约定未提交）。
- `tests/migrations_test.go` 的完整 `TestInt_Migrations0001UpDown` 在共享远端 Postgres 15 因 0018 `DROP ROLE lease_app` 集群角色依赖失败（0034/0035 的 up/down 段本身已通过）；CI fresh container 须确认绿。
- 192.168.3.109 上 butler 凭据绑在 browser-demo agent（钱包 `w_demo_bd725c48`）——被结算观察的是旧 agent 的 `w_manual_bd725c47`，两者别混。

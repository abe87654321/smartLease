# 交接检查点 / Checkpoint

| | |
| --- | --- |
| 保存时间 | 2026-12-23 06:10+08:00（近似） |
| HEAD | b28df6d（AUDIT-M4/M5 三次提交：`1ab863a` M4 代码、`44e25d9` M5 代码、`b28df6d` docs/review） |
| 工作区 | 32+ 个 `.go` 是 autocrlf 纯 CRLF 幻影（`git diff --ignore-cr-at-eol` 无差异）；M4/M5 代码/迁移/测试/文档均已提交；仍有意保留未跟踪：`docs/RESEARCH-*.md`、`docs/smartLease-architecture/`、两份 PDF、`tmp_manualtest/` |
| 本地门禁 | gofmt / go vet / staticcheck / unit（跳过 Int/Sec）/ `tests/security` / compile-all 全绿；本轮在全新远端 PG15 临时库实跑通过 `TestInt_TunnelCredentialIssueRotateRevokeAndScopes`（nodes）、`TestInt_RetirementEffective`（lessor，含凭据撤销断言）、`TestInt_WebhookSubscriptionDeliveryPersistence`、`TestInt_WebhookSecretRotationAndDecryptFailureAudit`（events）；迁移 0036/0037 up/down/约束段在 `TestInt_Migrations0001UpDown` 通过，全链 down-to-0 仍只在共享集群 0018 `DROP ROLE lease_app` 失败（已知环境限制）；临时库已删除 |

## 1. 手头这一步

- **AUDIT-M4/M5 代码部分已完成并提交（生产基础设施 launch gate 仍未做）**；无进行中任务。
  - `1ab863a` AUDIT-M4：每节点 frpc 凭据 broker（迁移 0036、mTLS `POST /node/v1/tunnel-credential`、SHA-256 存储/轮换/显式撤销/退役同事务撤销）、`nodeagent` `NODE_TUNNEL_CREDENTIAL_BROKER=true`（启动取新凭据、0600 frpc metadata、节点 mTLS 证书、重启轮换）、frp v0.72.1 原生 JSON HTTP 插件 `internal/frpsauth` + `cmd/frps-plugin`（`Login`/`NewProxy`/`Ping`，按节点活跃凭据和已分配 lease/pool deployment 域名授权，Ping 撤销/轮换断活连接）、`deploy/prod/frps/frps.example.toml`（空 auth token + mTLS trustedCaFile + 插件；无共享密钥）、`qft_` 脱敏/SI-10、`TestSec_SI20_FrpsConfigNoPlaintextVhost` 配置静态 pin；dev compose/frps 仍显式 dev-only 共享 token。
  - `44e25d9` AUDIT-M5（dev-only）：迁移 0037 移除明文 `secret_key`（旧订阅/投递按预发布 clean break 清空，需重建订阅），新增 ciphertext/wrapped_key/key_id/version 与约束；`internal/secretenc` 接口 + 显式 dev-only `LocalKeyCipher` 密钥环（`dev_only=true`、0600/regular/no-symlink，AES-256-GCM DEK+KEK，未知 key/篡改 fail-closed）；`cmd/webhook-keygen`；API 只拿 Encrypter、worker 拿 Cipher，`deliverOne` 在 HMAC 前才解密并在签名后清零；`secret_hash` 保留；worker 每 tick `ReencryptSecrets` 做密钥轮换重加密 + 固定原因审计/日志（无密文/明文），解密失败 fail-closed 且不发 HTTP；`WEBHOOK_SECRET_KEY_FILE` 缺失/非法使 API/worker 启动失败。
  - `b28df6d` 文档/裁定（AUDIT-M4-M5-INFRA、PROGRESS、DECISIONS、DEPLOYMENT 双语）；独立 `security-reviewer` 对工作区 M4/M5 diff 结论 **PASS WITH FINDINGS（1 LOW，无 HIGH/MEDIUM）**，LOW（PROGRESS compose 描述漂移）与缺失测试（frps 配置 SI-20 static pin）均已修复并记录在 DECISIONS。
  - 之前已完成：`700ed21` B5-LEASE-EXPIRE、`f3e1866` B4-SEC-FIX、`9557f76` B5-03-SEC-FIX、`0c6a674` B5-11、`9855f97` AUTH-X。
  - 收尾：`bd053fd` DEPLOYMENT.md（含 AUTH-X 上线清单第 13 条）；`9c14c70` 迁移头断言 35；`b536b50` 补交 sqlc models；`9fc9b83` B3-SEC-FIX；`2dcc55e` B5-LEASE-EXPIRE pickup 测试 region seed；`b087af2` B5-06-SEC-FIX；`1f377b3` B5-03-SEC-FOLLOWUP；`e85ec46` AUTH-X-SEC-FOLLOWUP；`ce635ea` B2/B4-SEC-FOLLOWUP；`7a71da2`/`4962086` docs；`a1ee71b`/`863a2e3` review 收尾与 checkpoint。
  - **本轮 owner 裁定实现**：AUTH-X 恢复码**保持不过期**（仅记录裁定，无代码改动）；B2 `token-contract/2.0`（scheme C 预发布 clean break，无 1.0 兼容）：
    - `97ebf34` B2-CONTRACT-2.0：`spec_version = token-contract/2.0`；保证期 `min_decode_tok_s` / `max_ttft_ms` / `credit_tiers[].threshold` 改为精确十进制 JSON 字符串（`ThroughputGuarantee`/`CreditTier` 自定义严格 JSON 编解码；拒绝 number/null/缺失/指数；新增 `contract.DecimalFromStringPlain`；1.0 双重 fail-closed 拒绝）；OpenAPI `TokenContract`（含 `plan_state.guarantee` 模式）改为 `type: string` + 严格十进制 pattern + 重新生成 `api/api.gen.go`（生成字段 string，无 float32）；owner 豁免 A0 `/v1` 响应形状冻结仅限这三个字段；`plan_state.guarantee` 本来即字符串；butler MD 直接打印字符串，签名仍走 raw bytes + JCS hash；新增 `TestTokenContract20StringGuaranteeDecimals`、SI-27 2.0 pinned canonical/hash 与 `TestSec_SI27_TokenContract20StringFields`；DESIGN/IMPLEMENTATION 同步。
    - `e064205` B2-CONTRACT-2.0-SEC-FIX：独立 `security-reviewer` PASS WITH FINDINGS（2 LOW，无 HIGH/MEDIUM），两条 LOW 已修——收紧 OpenAPI 保证期字段 pattern 为 `^(0|[1-9][0-9]*)(?:\.[0-9]{1,6})?$`，并让 `tokenflow/plans.go`（及测试 fixture）用 `contract.DecimalFromStringPlain` 解析 benchmark 保证期下限；补 SI-27 static pin。
- **待办（最近）**：`B5-LEASE-EXPIRE` 尚未部署到 192.168.3.109；2026-12-23 18:00 CST 后先核验两份 1 天租约（预期仍 `signed`、2 笔 hold open、138 CNY held、钱包 `w_manual_bd725c47` 862.00、无 `billing.*` 行），然后部署当前 main（含 `9855f97` 及后续修复、以及本次 M4/M5 迁移 0036/0037）到 109：control-plane（api/worker/prober）先于 nodeagent，且在任何节点接入前；观察 worker 把两份租约解析为 `failed` + hold 全释放 + 钱包 1000.00。**部署 109 前必须为 api/worker 生成 dev-only `WEBHOOK_SECRET_KEY_FILE`（`go run ./cmd/webhook-keygen -out ...`，0600），否则 API/worker 会 fail-closed 启动失败；迁移 0037 会清空旧 webhook 订阅/投递（需重建订阅）。**
- **B5-08 堵点已解除（owner 2026-12-23 裁定）**：当前只有两个不同模型端点（`.111:8000` vLLM `qwen3.8-27b`、`.117:18080` llama.cpp `Qwythos9B`），无法组同 recipe 双 provider；owner 决定不在当前阶段做路径 A，改为路径 B 冒烟测试并立即解除 B5-08 对开发的阻塞。直连标准探针冒烟结果见 `docs/testing/B5-08-private-run.md`（chat/coding/long_doc 各 1 轮；`qwen3.8-27b` 全 ok，`Qwythos9B` long_doc 为 short_output）；平台设置保持 v2026-12-1，5%/99%/15min 的正式验证留到实际服务过程。**B5-09/B5-10/B5-12/B5-13/B5-14/B5-15/B5-16 已解除阻塞，下一编码任务是 B5-09（可先做）或 B5-12。**
- **CI**：`2dcc55e`（run 51074647503）、`7a71da2`（run 51075460854）、`4962086`（run 51075657730）、`863a2e3`（run 51077014749）、`97ebf34`（run 51175061571）、`e064205`、`18241f2`（run 51177378786）均 success；**`1ab863a`/`44e25d9`/`b28df6d` 推送后的最新 CI run 需确认绿**。

## 2. 安全审查结论（全部记入 DECISIONS 2026-12-22）

- 之前各批（B3/B2/B4/B5-03/B5-06/B5-11/AUTH-X）与收尾 diff 复审均已记录；收尾 diff `9855f97..HEAD` 复审 PASS WITH FINDINGS 4 LOW，1 条测试已补，3 条已记录。
- **B2-CONTRACT-2.0 审查**（`863a2e3..97ebf34`）：PASS WITH FINDINGS（2 LOW，无 HIGH/MEDIUM）；两条 LOW 在 `e064205` 修复：OpenAPI decimal pattern 收紧 + `plans.go`/fixture 改用 `DecimalFromStringPlain`；验证无 float 路径、严格 2.0 string wire、1.0 fail-closed、OpenAPI 变更仅限豁免三字段、SI-27/unit 全绿。

## 3. 试过并否决的

| 方案 | 为什么否决 |
| --- | --- |
| 给 `lease_app` 补授 `ledger_entries` 的 UPDATE 权限 | 破坏 0018 迁移的 append-only 姿势与 `tests/migrations_test.go` 的权限 pin；已由 `B5-LEDGER-FIX` 改为去掉 `FOR UPDATE` 尾读 |
| `B5-08` 现在做 7 天私测 | 单 provider 无法验证 5% tie-gap；owner 已搁置，等 ≥2 家竞争 provider |
| AUTH-X 用 TOTP/密码/邮箱后备 | owner 明确否决；恢复码只授权注册新 passkey，不是第二登录因素 |
| 把 `route_preferences` 的 offer 校验绑在 router 当前可用 catalog | 会让 lessor 暂停/节点退役后连改 fallback 都被 400 "new contract needed" 拒绝；改为 variant provider map（所有部署） |
| 迁移测试在共享远端集群上跑完整 down-to-0 | 0018 的 `DROP ROLE lease_app` 受集群级其他库（生产 `compute_lease`）依赖影响；CI fresh container 已绿 |
| AUTH-X 恢复码加过期 | owner 裁定保持不过期（可重新生成撤销未使用码）；不发明期限 |
| B2 OpenAPI 走 additive 镜像字段/保留 1.0 兼容 | owner 选择方案 C 且当前无客户：直接预发布 break 到 `token-contract/2.0`，不保留 1.0、不建 `/v2` 路由，A0 形状豁免仅限三个保证期字段 |

## 4. 下一步（按优先级）

1. 确认 `1ab863a`/`44e25d9`/`b28df6d` 推送后的最新 GitHub Actions run 为 success；若失败按日志修复。
2. 2026-12-23 18:00 CST 后按 §1 核验 109 活库两份租约，然后部署当前 main 到 109（api/worker/prober 重建，保留 .bak 回滚；先不要接节点），部署前生成 `/etc/compute-lease/keys/webhook-secret-keys.json` 并给 api/worker 设 `WEBHOOK_SECRET_KEY_FILE`；观察 `lease.timers` 把两份 signed day lease 解析为 failed + hold 全释放 + 钱包 1000.00。**部署前注意**：本地若有旧 `token-contract/1.0` dev 数据，2.0 代码会拒绝；无正式客户可按需清理/重建；迁移 0037 清空旧 webhook 数据。
3. `B5-08` 保持 blocked；`B5-09` 及依赖任务 blocked。
4. 后续可选：B5-12（sessions follow choice）需先获 owner 解除 B5-08 hold；B5-13/14/15/16 按 build file。
5. M4/M5 生产 launch gate（不在代码任务内）：M4 frps ≥2/地域+DNS 故障转移、稳定 CA/节点证书生命周期、插件只读 DB 角色、真实 frps/frpc e2e；M5 生产 KMS/HSM（与平台签名密钥分离）+ 仅 worker 解密 IAM + 轮换演练。
6. 剩余 recorded 项：B4 DataClass call-site pin 等合约引入 data-class 字段时再做；其他已裁定/关闭；launch gate 的人工/基础设施项仍见 PROGRESS/DECISIONS。

## 5. 本次会话未解决的疑问

- `1ab863a`/`44e25d9`/`b28df6d` 最新 CI 尚未在写入 checkpoint 前确认（需看 GitHub Actions run）。
- 未跟踪的 `docs/RESEARCH-*.md`、`docs/smartLease-architecture/`、两份 PDF、`tmp_manualtest/` 未提交（research/architecture/PDF 是否纳入版本库待 owner 决定；`tmp_manualtest` 是临时目录）。
- 共享远端 Postgres 15 跑完整 `TestInt_Migrations0001UpDown` 仍在 0018 `DROP ROLE lease_app` 受集群其他库依赖影响；CI fresh Postgres 16 已完整通过。
- 192.168.3.109 上 butler 凭据绑在 browser-demo agent（钱包 `w_demo_bd725c48`）——被结算观察的是旧 agent 的 `w_manual_bd725c47`，两者别混。
- 旧 `token-contract/1.0` 已故意不兼容（owner scheme C 决定）；如 109 开发库里有 1.0 token contract 数据，需清理或重建。

- **B5-09 done (this commit)**: market read API (Board/Graph/Evidence/Changes) in internal/market + cmd/api/market.go + additive OpenAPI; security-reviewer PASS WITH FINDINGS (1 MEDIUM fixed: CI-gated TestInt_MarketReadQueriesRegionScoped PASS on fresh remote PG15; 2 LOW fixed; 1 cosmetic LOW ruled); local gofmt/vet/staticcheck/unit/security/compile/redocly lint green. Next build task: B5-10 live stream.

- **B5-10 done (this commit)**: GET /v1/market/models/{model}/stream SSE live board stream (initial board event, 5s snapshot-id poll, 15s heartbeat, 30s token re-check, 3/agent + 100/process limiter with 429 Retry-After, write-deadline clear, expiry/revoked/frozen/disconnect end + slot release) in cmd/api/market.go + OpenAPI; security-reviewer PASS WITH FINDINGS (2 LOW fixed, 4 test gaps closed); local gofmt/vet/staticcheck/unit/security/compile/redocly green. Next build task: B5-12 sessions follow choice (B5-11 already done).


- **B5-12 done (this commit)**: sessions follow the saved route choice and log why (router fastest/pinned + BoardView; session rule order offer_id > strategy > saved choice > cheapest; locked choice 403 choice_locked; pinned/requested stop -> 409 pinned_unavailable, next_best -> auto fastest; 10-min snapshot freshness with board-read degradation; reason priority + actors + append-only same-tx trail, trail failure rolls back session; B5-06 aimed probes write no trail and store offer_id NULL; additive API response offer_id/provider/board_snapshot_id/change + request offer_id/fallback with A0 required list unchanged; SI-41 extended). Tests: 13 new CI-gated TestInt_* all PASS together on a fresh remote PG15 scratch DB; local make gen/gofmt/vet/staticcheck/unit/security/compile-all/redocly green. Security review: PASS WITH FINDINGS (2 MEDIUM + 3 LOW, test gaps only; all closed with TestInt_SessionRefusalTrailFailureReturnsErrorNotRefusal, TestInt_SessionLockedChoiceStrategyGate, TestInt_SessionRequestStrategyOverridesSavedChoice, TestInt_SessionRequestOfferFallbackNextBestWithPreviousProvider, TestInt_SessionBoardFreshnessBoundary; verdict in DECISIONS). Next build task: B5-13 CLI/MCP (B5-13 in docs/PERFORMANCE-BILLBOARD-BUILD.md).


- **B5-13 done (this commit)**: CLI and MCP for market board/evidence/changes and token route show/use/best/history (`internal/butler/market.go` + app/token wiring, `internal/mcp/tools.go` 5 new tools: market.board, market.changes, route.get, route.history read-only; route.set write-only no lock fields; documentation/integration README updated to 25 tools). Local gates: gofmt/vet/staticcheck/unit/security/compile green; no OpenAPI/migration changes. Next build task: B5-14 web page (billboard, switch, history) per docs/PERFORMANCE-BILLBOARD-BUILD.md.


- **B5-14 done (f8f9cc5, 006fd11, a19c4ce)**: provider billboard / switch / history web page + C4-01 owner tokenflow preference/lock/history functions; tests `internal/approval/market_test.go`, `tests/security/si45_market_page_test.go`, `internal/tokenflow/preferences_owner_int_test.go` (PASS on fresh remote PG15), `cmd/api/market_console_test.go`; visual check 1280/390 via Playwright Edge (scrollWidth==clientWidth); local unit/security/vet/staticcheck green; no OpenAPI/migration change (sqlc regenerated for tokenflow/perf queries). Security reviews PASS WITH FINDINGS (medium OCC + si45 + snapshot + tests fixed in `006fd11`; switch-result untrusted-name label fixed in `a19c4ce`; 1 cosmetic LOW accepted and recorded in DECISIONS). Next: B5-15 model check (step 6 needs owner approval).

- **B5-15 code done (steps 1-5; step 6 owner approval pending)**: migration 0038 model_checks (append-only, effective query skips inconclusive), perfstore loads checks into board gate, perf WithModelCheckRequired new version 2026-12-2 (DefaultSettings still false), prober embedded v1 test set (24/6/2) + HTTPS client + schema/sequence validation + CompareModelCheck/ResolveModelCheckAttempt + per-recipe reference runner (first fail retry 5m; fail only if both fail) + randomized daily/weekly schedule + config model_check_references + cmd/prober writer/scheduler; tests pass locally and remote PG15 (TestInt_ModelChecksEffectiveAndAppendOnly; migration 0038 section). Next build task: B5-16 final checks, but B5-15 step 6 requires owner approval after 7 days without unexplained fail.

- **2026-12-23 13:26 UTC — 109 deployed to `43484a8` + B5-LEASE-EXPIRE live verified**: backups `/opt/compute-lease/backups/b5-43484a8-20261223T132532Z` and `...132557Z`; goose DB 38 (0034–0038 applied); webhook key file `/etc/compute-lease/keys/webhook-secret-keys.json` 0600 lease:lease + `WEBHOOK_SECRET_KEY_FILE` added to api/worker env; binaries api/worker/prober/butler installed; api/worker active, catalog/link 200, `/market` 401. Worker `lease.timers` resolved both never-started signed day leases to `failed`, holds `released` (captured 0), wallet `w_manual_bd725c47` 1000.00 / held 0, 0 charges, 6 ledger rows seq 1..6 (`billing.released` reason `scheduling_failed`), 2 invoice.issued/lease.failed events. Nodeagent not connected; prober inactive/unconfigured.

- **B5-16 done (this commit)**: docs synced (DESIGN §0.5/§8.9/§10.1-10.3/§11; IMPLEMENTATION §5 B5 tables/§6.21/§7 SI-43..45/§9 B5 tasks/§10 suites; DB_ROLES append-only trail tables); new `tests/e2e/b5_test.go` TestInt_B5SwitchAndAudit PASS on remote PG15; committed generated models.go ModelCheck; pushed + CI check recorded after push. B5-01..B5-14 + B5-16 done; B5-15 code done with step 6 awaiting owner approval (7 days, RequireModelCheck true version 2026-12-2). Next: deploy/operations follow-ups or owner decisions.

- **B5-CI-FIX done**: CI runs 51260910543/51260710499/51245434563 failed in `make test-int` e2e because `cmd/api` (and worker) now fail closed without `WEBHOOK_SECRET_KEY_FILE` after AUDIT-M5; e2e harness now generates temp dev-only key files for API and worker. Also updated `TestInt_A301MCPStdioAndHTTPFlow` expected MCP tool list to the 25 tools added by B5-13. Local e2e on fresh remote PG15: all pass except Docker-only `TestInt_A114DevFRPSConfigStarts` (no local Docker; CI gate). Pushed `e212750`; CI run 51321062020 success (make check green).

- **Pushed (2026-12-23)**: via local browser proxy `127.0.0.1:1099` (`HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:1099`), `git push origin main` succeeded and `git ls-remote origin refs/heads/main` = `8f94684353858cc910d01029de1247a4c9a665f3`; remote main includes B5-08 `5bb62d5`, B5-09 `f335edd`, B5-10 `17c07fa`, B5-12 `783d682`, B5-13 `8f94684`. Next build task: B5-14 web page (billboard, switch, history) per `docs/PERFORMANCE-BILLBOARD-BUILD.md`; B5-15 step 6 still needs owner approval.

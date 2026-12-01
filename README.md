# bepack-registry

BePack 来源登记、Release 独立复验与版本索引仓库。本仓库只保存索引、验证记录和桥接服务代码，不托管 `.bepack`、插件或游戏本体。

## 当前状态

已实现可离线测试的验证器、记录/撤回模型、内容寻址 catalog 生成器、四个 GitHub Actions 工作流、`pack-released` 签名 Webhook 桥和 JSON Schema。`npm test` 与空仓库 smoke 可在本地通过。

尚未部署 GitHub App、Actions Secrets、Webhook 主机、V1 VirusTotal 生产凭证或 catalog Pages/镜像；`catalog` 分支、自动合并和生产端到端收录尚未实际运行。因此不要对外宣称索引服务已经上线。

## Windows V2 自动收录

作者仓库须公开并开启 GitHub 不可变 Release。Windows 标准包使用 `v<version>-windows`，只上传一个 `.bepack`。发布 App 自动设置 `bepack-v2` Topic，作者不需要手动设置 Topic、安装 Notifier、配置 Webhook、提供扫描凭据或提交登记。

Registry 每 6 小时搜索公开 Topic，并以仓库数字 ID 重新获取仓库、公开 Release、Tag 和实际资产。Topic 仅用于发现；只有通过发布身份、字节完整性和包格式验证的版本才能登记。首个版本与来源记录在同一个 PR 中写入，目录键为 `github.repo-<repository_id>`。已登记仓库继续按数字 ID 查询，不依赖 Topic；同一所有者的仓库改名不会改变目录键，转移所有权需要官方复核。可用 `registry-sync` 输入仓库数字 ID 和可选的完整 Tag 重试。

V2 发现、同步和可信 PR 复验不查询或上传 VirusTotal，不读取上传同意文件，也不依赖 `VT_API_KEY`。Registry 仍复核不可变 Release、Tag commit、资产 ID 和实际字节摘要、ZIP 和清单、外链资源及覆盖文件，并在下载后重新检查 GitHub 元数据。新记录写入 `verification.scan_status: "not_performed"`、`verification.scan_checked_at: null` 和空 `evidence`；`scan_subjects` 保留字节摘要，不表示执行过扫描，`verified_at` 是完整性复验时间。旧 V2 扫描记录保持可读且不会改写，不重新查询其历史结果。

`VT_API_KEY` 仅用于 V1；缺少密钥时全量任务记录 V1 待处理并继续 V2，可信 PR 检查仍不接受未经扫描复验的 V1 新记录。搜索若返回不完整结果或超过 GitHub 单查询 1,000 项上限，只停止本轮新来源发现，已知仓库仍继续轮询；可用数字 ID 重试。Registry API 配额、生产账户权限与 GitHub Actions 端到端仍需要实测。

生产仓库需开启 squash 和 GitHub auto-merge。默认分支需通过启用的 GitHub ruleset 将 `registry-check` 的 `check` 和 `registry-verify` 的 `verify-records` 两项 Actions job 设为严格必需检查。同步通过 GitHub 分支规则 API 复核该设置。Registry Writer App 的安装身份须有启用 auto-merge 的权限，且不得绕过分支保护。同步仅自动合并新增的 V2 来源与版本记录。

## 数据与代码

- `sources/`：来源记录，一包一个文件。V1 来源经人工审核，V2 来源按仓库数字 ID 自动登记。
- `releases/`：可信验证器生成的不可变版本记录，不接受作者自报扫描通过。V2 新记录明确标记未扫描。
- `withdrawals/`：追加的撤回、隔离或恢复状态，不覆盖原始摘要。
- `schemas/`：source、release-record、withdrawal、registry、pack-history 的 JSON Schema。
- `lib/`：严格 JSON、路径、ZIP、包/锁复验、GitHub API、VirusTotal、Release 复验、记录、catalog、同步。
- `scripts/`：PR 检查、Release 复验、同步、catalog 构建、App token、Bot PR、空仓库 smoke。
- `bridge/`：接收 GitHub `release` Webhook、验签、持久化去重并发送 `pack-released` 的独立服务。
- `.github/workflows/`：`registry-check`、`registry-verify`、`registry-sync`、`registry-publish`。

## 最短验证

```powershell
cd D:\CopperGolem\Bepack\bepack-registry
npm ci --ignore-scripts --no-audit --no-fund
npm test
node scripts/smoke.mjs
node scripts/check-pr.mjs --offline --base origin/main
```

预期退出码均为 0。当前空仓库 smoke 输出 `packs=0`、`details=0`、`registry_bytes=177`。完整命令、缺失配置和退出码见 [索引服务模块](../../docs/bepack-索引服务模块.md)。

## 信任边界

1. 作者仓库、Release 资产和扫描报告都不可信；`registry-sync` 重新读取仓库、Tag、Release、资产 ID 和实际字节，并自己计算 SHA-256。
2. V1 的 VirusTotal Analysis 必须为 `completed`，并独立查询 `/analyses/{id}/item` 绑定文件 SHA；扫描须为零恶意/可疑且有有效引擎结果。V2 复验只证明发布身份、格式与完整性，不证明内容无恶意。
3. 同包同版本出现资产 ID、Tag commit、大小或摘要变化时进入隔离，不重绑新摘要；删除 Release 只标记 unavailable。
4. 普通新增版本可由 Bot 生成 PR，但合并前必须通过 `registry-check` 和运行可信 base 代码的 `registry-verify`；来源转移、工具升级、策略变更和解除隔离始终人工审核。
5. `catalog` 只包含 `registry.json` 和内容寻址的 `packs/<sha256>.json`，不包含包体或可执行组件。

## 文档

- [收录指南](docs/收录指南.md)
- [运维与撤回](docs/运维与撤回.md)
- [索引服务模块](../../docs/bepack-索引服务模块.md)
- [工坊后端对接契约](../../docs/bepack-工坊后端对接契约.md)
- [仓库设计](../../docs/bepack-registry-仓库设计.md)

## 限制

仓库尚未确定开源许可，不默认授权。作者工作流不得持有官方写凭证；通知 App 与发布 Bot App 必须分离。所有外部配置和未验证风险见索引服务模块文档。

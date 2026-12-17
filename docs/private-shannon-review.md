# Shannon 私有版的静态证据与单条修复验证

## 分层判断

源码的模块分层已经明确。CLI 管工作区和运行参数，Temporal 管编排与恢复，Recon 采集应用线索，Capella 形成静态候选，归并层整理来源，报告层生成 JSON、SARIF 和人读报告。工作区恢复复用同一次评估里的有效阶段产物，粒度通常是阶段或 Agent。修复提交需要自己的回归证据。源码中没有按 Recon 候选 ID 启动后续单条验证的公开入口，Recon 编号也没有与报告编号一一对应的契约。

已有 SARIF 可以直接支持结果定位、分诊、版本差异和人工指定的单条回归。Capella 内部 SARIF、最终 `report.sarif` 和第三方 SARIF 分别记录静态候选、最终报告和外部工具发现，覆盖范围及来源有各自的契约。Recon Markdown 列的是待调查线索。本地 Photoview 的 `recon_deliverable.md` 有 43 个授权候选编号。编号是在单次报告里按照排序分配的，跨运行用证据摘要和仓库标识定位。

## 外部 SARIF 入口设计

入口放在 CI 证据层。可信扫描作业上传原始文件和运行清单。先绑定仓库、源码 SHA、覆盖范围、引擎、版本、规则集摘要、完成状态和产物摘要，再按 `run` 解析规则、`artifactLocation` 基路径和 `codeFlows`。定位要求落在同一 SHA 的仓库内。缺少定位、路径超出仓库、摘要不匹配的条目分别计数。原件保留供追溯。归一化视图只保留必要的源码定位和来源引用，导入无需读取 SARIF 中的外部 URI。

| 输入证据 | 归一化结果 | 分诊和发布处置 |
|---|---|---|
| 规则命中，只有文件或行 | `location-only`，保留规则 ID 和位置 | 进人工分诊，或由静态规则做进一步检查。规则本身经团队批准为确定性门禁时，按独立规则策略判定。 |
| 引擎提供有序代码流 | `reported-path`，保留来源、顺序、路径覆盖范围与原文件指针 | 校验实际定位，保留起点、终点和能解析的路径步骤。允许缺省步骤及多条路径，记录引擎可见范围和中断原因。 |
| Capella 提供代码路径和审计判断 | 独立的 `reported-path`，来源标记为 Capella | 与外部证据并列。代码的中间调用和分支可以由人工检查。Capella 内部 `verified` 是其静态筛选语义，发布策略独立判断。 |
| 对应修复通过了独立、明确的组件回归 | `regression-passed`，记录测试名、修复 SHA、运行环境和结果 | 只证明该用例的修复行为。工单状态还须对齐适用版本和基线。 |

外部引擎的证据能力按规则、语言、配置判断。CodeQL 的 `path-problem` 查询可以产生 `codeFlows`。Semgrep CE 的分析范围以函数内为主，Semgrep Code 支持跨函数，以及可选的跨文件分析。SARIF 允许不提供代码流，因此同一引擎的不同规则也可能落在不同证据级别。验证后仍然保留来源，避免把外部命中改写成 Capella 已审计的产物。

建议使用三个有明确版本的对象。

- **运行清单**记录 `repository`、`sourceCommit`、`artifactDigest`、`toolVersion`、`rulesetDigest`、`scope` 和 `completeness`。完整性独立于结果数量。
- **静态证据**记录 `id`、`runRef`、原规则标识、可空的 CWE、原始严重度、主要位置、可选的有序路径、路径覆盖及来源。上传原件随结果保留，不合成缺失的数据流。相同工具的稳定指纹可用于跟踪，缺失时让产物摘要、run 索引和结果索引提供确定的证据引用。跨工具只在源码上下文和位置吻合时建立候选关联，由人工确认。
- **修复验证**记录证据引用、基线 SHA、修复 SHA、测试用例名称、版本和状态。两份历史证据可指向同一个修复测试。用已批准的本地回归测试验证修复前的行为差异、修复后的预期行为，以及正常输入的对照。外部报告文本只参与记录和定位。

首版的兼容样本需要覆盖 2.1.0 多 `run`、无路径、单文件路径、跨文件路径、无源码位置、路径越界、同位置多条规则、空结果和扫描部分完成。每个输入都能落到正常接收、缺少证据或拒绝三者之一，让报告层可解释其可用性。

## 静态 LLM 并发要求

Photoview 的实际日志显示，第二次 `research` 从 10:50:09 到 14:50:09，达到 4 小时单次执行上限。共计划 22 项静态审计，完成的 9 个检查点保留了 63 条候选，最后静态 SARIF 是空的。这轮的静态初筛并发是 4，深入审计并发是 2。`d72c082` 的通用配置仍把 audit 并发限制在其默认值以内。

提高并发纳入私有版需求。在独立的**源码静态审计**作业里设置单独的并发参数，目标支持 8 和 10，首个候选默认 8，10 作为同一批任务的对照。初筛分批与 audit 并发解耦。批次级别限制在途请求，同时按供应商的请求和 token 限额控制流量。队列等待、单项执行和整批截止分别计时，上游限流时退避并提高可观察性。保留 2、4 作为对照和回退值。当前代码把部分研究预算和工作池比例关联，高并发方案必须独立校准预算，保留为最慢任务、限流和重试所需的时间。

在静态作业里按调查项保存独立、原子写入的检查点，键包含源码 SHA、计划及任务内容、静态审计版本和模型配置。并发值只决定派发顺序时，恢复应复用已完成的检查点。到截止时间先停止派发，保留合法已完成项，导出候选和 `partial` 覆盖信息，记录待补任务。将 `planned / completed / timed_out / pending` 与候选数分开上报。以同一批 22 项做 2、4、8、10 的局部压测，并做一次人为超时恢复。验收包含真实供应商配额下跑完计划、耗时缩短、429 可控和结果在恢复后不丢失。代码与产物回归脚本所在的提交先建立验证入口，静态并发和导入适配是后续开发项。

## 单条修复验证

`tools/review-finding.py` 读取已保存的 Recon 或 SARIF。Recon 按 `AUTHZ-CAND-*` 编号选择，输出 Markdown 行号。SARIF 按从 1 开始的 `run:result` 选择，输出规则和路径数量。两种编号都要与对应文件 SHA-256 配对。如果同一工单需要多次验证，传 `--expect-digest` 固定证据版本。

```sh
# 列出历史报告中的候选编号
python3 tools/review-finding.py --recon /path/to/recon_deliverable.md

# 按报告里的编号定位一条候选
python3 tools/review-finding.py --recon /path/to/recon_deliverable.md --id AUTHZ-CAND-01

# 对已有 SARIF 结果运行修复仓库中指定的单元测试
python3 tools/review-finding.py --sarif /path/to/report.sarif --id 1:1 \
  --repo /path/to/fix-worktree --timeout 90 -- \
  python3 -m unittest tests.test_policy.PolicyTests.test_preserves_expected_access
```

最后一条的测试命令是示例，替换成目标仓库现有、专注于修复行为的本地测试即可。可以把同一个证据文件和测试分别指向基线和修复工作区，检查基线结果与预期差异一致、修复版本通过。如果修复尚未提交，输出中的 `worktree_dirty` 会标出来，发布证据应在提交后的干净工作区复跑。脚本也会记录实际测试 SHA。退出码 `0` 表示所请求的列出、选择或测试通过，`1` 表示测试执行失败，`2` 表示输入或启动错误，`124` 表示测试超时。机器消费者还应检查输出的 `status`，其中 `selected_only` 只表示定位成功。

这条链路用来验证安全约束和业务行为。仓库测试应使用合成数据、测试替身或进程内组件测试，避免启动整套基于模型的评估。推荐先在可信 Git 工作区明确选定测试，再绑定保存的证据编号。脚本的测试命令来自开发者显式传入的参数，与报告文本完全独立。

## 资料

- [SARIF 2.1.0 标准](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)
- [CodeQL CLI SARIF 输出](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/sarif-output)
- [Semgrep 跨文件分析](https://docs.semgrep.dev/semgrep-code/semgrep-pro-engine-intro)
- [Temporal Activity 超时](https://docs.temporal.io/develop/typescript/activities/timeouts)

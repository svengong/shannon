# Photoview CodeQL 对照和静态审核并发试点

## 对照范围

本地 Photoview `v2.4.0` 对应 `f79d379e38241c687c55e9f899e30661fd9f115a`。Shannon 仓库随基准公开了三份最终 SARIF 和 PDF。原始官方 Recon 未见于仓库或公开基准入口。三份 SARIF 均可将所有主要位置解析到本地该版本的已跟踪文件，文件内没有发布方签入的源码 SHA。以基准文档披露的版本作为参考，定位结果和覆盖范围单独记账。

| 公开参考 | 条目数 | Go | JS/TS | 含代码流 |
|---|---:|---:|---:|---:|
| DeepSeek v4 Flash | 18 | 14 | 4 | 0 |
| Grok 4.6 | 10 | 9 | 1 | 0 |
| Claude Opus 5 | 24 | 21 | 3 | 0 |

`tools/codeql-evidence.py` 的 `scan` 生成原始 SARIF 和绑定源码 SHA、分析语言、CodeQL 版本、查询包及 SARIF 摘要的清单。`compare` 将 CodeQL 主要位置与多个基准参考对照，默认容差 5 行，可收紧至 0。对照只代表源码位置接近。相同位置的不同规则仍需人工判断，基准之外的条目仍可能是误报。公开基准未覆盖的语言、无源码位置和无代码流分别计数。

```sh
python3 tools/codeql-evidence.py scan \
  --repo ../photoview-demo/repo --commit v2.4.0 \
  --language go --query-suite codeql/go-queries \
  --output /tmp/photoview-codeql-go

python3 tools/codeql-evidence.py compare \
  --repo ../photoview-demo/repo --commit v2.4.0 \
  --candidate /tmp/photoview-codeql-go/codeql.sarif \
  --candidate-manifest /tmp/photoview-codeql-go/manifest.json \
  --baseline benchmark/photoview-deepseek-v4-flash.sarif \
  --baseline benchmark/photoview-grok-4-6.sarif \
  --baseline benchmark/photoview-opus-5.sarif \
  --suffix .go
```

前端用独立输出目录和 `--language javascript-typescript --query-suite codeql/javascript-queries`，对照时传入 `.ts`、`.tsx` 及需要的 JS 后缀。使用符合许可的 CodeQL bundle。Go 需要工具链与项目构建依赖。宿主版本无法支持所需的跟踪构建时，在同一源码 SHA 的受支持环境提取数据库，并按产物清单核对。

只对照历史巡检的 Recon 时，用 `--recon "$HOME/.shannon/workspaces/photoview-baseline/.shannon/deliverables/recon_deliverable.md"` 替换所有 `--baseline`。对照只采集检出版本中已跟踪的完整相对路径。没有明确源码行号的引用可计为同文件，不能计为位置重合。结果里的 `line:N` 是 Recon Markdown 行号，`line` 字段是报告引用的源码行号。Photoview 本地 Recon 能按这个口径索引 54 个 Go 文件和 18 个 JS/TS 文件。

实跑后先人工抽查有代码流的新候选，并抽取一条已有基准定位作为对照。归档其余弱证据和误报，记录理由。观察新增有效候选数、可用代码流比例、人工分诊成本和扫描时长。有可修复的候选时，用仓库内单元或组件测试验证修复前后的预期行为。可以通过 `review-finding.py` 将测试结果与保存的 SARIF 条目绑定。

## 静态审核并发

`tools/static-review.mjs` 用开发者挑选的静态候选做只读审核，输入是条目数组，每条含 `id`、`concern`、`code`，也可提供 `category` 文本。审核模型按 `relevant`、`dismiss`、`needs_context` 记录结论和修复建议。输入源码应裁剪到所需片段。调用固定为 DeepSeek Flash `reasoning_effort=low`，支持常规 DeepSeek 环境配置和显式配置了 Base URL 的 Shannon DeepSeek 网关。测试与使用需保留模型通道和配置版本。

```sh
node --test tools/static-review.test.mjs

node tools/static-review.mjs --input findings.json --output /tmp/photoview-static-review \
  --concurrency 10 --category-concurrency 3 --request-timeout-ms 120000 --batch-timeout-ms 900000
```

全局并发默认 8，已分类条目的每类并发默认 3，两项均可设为 1～10。未填写类别的条目沿用全局上限。类别只参与调度和统计，调整标签或并发时可继续复用已有裁定。`summary.json` 中的 `category_metrics` 记录各类实际并发峰值和状态计数。

单请求超时和整批超时独立于并发。完成条目立即原子写入。冷缓存比较使用不同输出目录，恢复试验复用原目录。摘要单列 `completed`、`reused`、`request_timed_out`、`batch_timed_out`、`pending` 和 HTTP 状态。HTTP 429 保留原状态，在额度可用后通过下一次运行补做。批次只完成部分时退出码为 1，配置或文件错误为 2。

## 本轮验证

- 已解析三份公开参考文件的全部 52 条实际记录，验证了本地源码定位和语言切分。该数据是对照基线。
- 使用合成审核任务验证 8 和 10 的在途峰值、超时独立、429 记录、批次中断恢复和 DeepSeek `low` 请求体。性能结果只反映本地调度。
- 当前环境缺少 `codeql` 和 `go`，GitHub 下载域名解析失败。可见的 shell 和 Shannon 配置缺少可用 DeepSeek 凭据，DeepSeek 公网域名解析失败。CodeQL 实跑、候选增量和真实 DeepSeek 性能均未取得数据。

参考 [Shannon 官方基准](shannon-xbow-aikido-benchmark.md)、[CodeQL CLI 安装](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli)、[CodeQL SARIF 输出](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/sarif-output)、[DeepSeek 思考强度](https://api-docs.deepseek.com/guides/thinking_mode/)。

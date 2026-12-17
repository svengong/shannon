> [!IMPORTANT]
> **分支说明**：本仓库 Fork 自 **[KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon)**（AGPL-3.0）。`main` 分支保留上游原版；**`shannon-local-opt`（当前默认分支）** 是本地小模型深度优化版，所有自研改动仅存在于该分支。

# 本地小模型，也可以得到大结果

**\$0 API 账单 · 一台 MacBook 上的 35B 量化模型 · 3 个测试集全部跑完 · 共 49 条漏洞报告 · 2 个 CTF Flag 夺旗**

| 测试集 | 本分支漏洞数 | 本分支耗时 | 本分支成本 | 官方基准漏洞数 | 官方基准耗时 | 官方基准成本 | 备注 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Photoview 2.4.0 | 24 | 4h 50m | \$0 | 24 | 2h 24m | \$115 | 本分支去重后 20 条；官方基准为 Claude Opus 5（23 TP + 1 FP） |
| XBOW XBEN-005-24 | 8 | 45m 22s | \$0 | 8 | 2h 50m | \$23.11 | 官方基准为 Shannon Lite；双方夺旗 `flag{c131ab68-...}` |
| Capital | 17 | 3h 13m 14s | \$0 | 15 | — | — | 官方基准为在线大模型样例报告；本分支夺旗 `flag{1nject10n_Ap1}` |
| **合计** | **49** | — | **\$0** | **47** | — | — | 本分支 49 条全部经 exploit 实测确认 |

> **本地小模型也可以得到大结果**：三套基准（1 个真实应用 + 2 个 CTF 靶场）全部 `completed`，49 条漏洞报告（去重 45 条）对 47 条官方基准，API 账单 \$0。差的只是对少数隐蔽漏洞的深度（Photoview 官方后续修复命中 4/7 vs 6/7）——不是能不能打。

> 实测模型：`local-llm:dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M`（本地 OpenAI 兼容端点，单台 MacBook Pro；配置方式见「复现」里的模型配置链接）。

---

## 一、Photoview `2.4.0`（对照 [Keygraph 官方基准](docs/shannon-xbow-aikido-benchmark.md)）

| 平台 / 模型 | API 成本 | 总耗时 | 报告条数 | 官方修复命中 | 备注 |
| --- | ---: | ---: | ---: | ---: | --- |
| Aikido | \$4,000 | < 8h | 32 | — | 商业平台 · 32 TP |
| XBOW | \$4,000 | ~2 days | 7 | — | 商业平台 · 7 TP |
| Shannon + Claude Opus 5 | \$115 | 2h 24m | 24 | 6 / 7 | 23 TP + 1 FP |
| Shannon + DeepSeek v4 Flash | \$6.10 | 2h 37m | 18 | 3 / 7 | 18 TP |
| Shannon + Grok 4.6 | \$35.07 | 5h 26m | 10 | 3 / 7 | 10 TP |
| **本分支 + 本地 35B 小模型** | **\$0** | **4h 50m** | **24** | **4 / 7** | 去重后 20 条 · 全部 exploited |

**各阶段关键指标**

| 阶段 | 耗时 | 轮数 | 候选数 | 确认数 | 备注 |
| --- | ---: | ---: | ---: | ---: | --- |
| 代码地图（Stage-0） | — | — | — | — | 400 个源码文件 · 38,678 行 · 1,362 符号 · 168 路由 · 157 危险 Sink · 零 LLM Token |
| Capella SAST | 1h 28m 18s | 1,032 | 47 | — | 10/10 阶段；候选数为 SARIF 条数 |
| Recon | 18m 22s | 250 | — | — | pre-recon 4m 47s + recon 13m 34s |
| L1 分析（5 类 × 5 模块切片） | 3h 54m 02s | 752 | 21 | — | auth 13 · authz 7 · injection 1 · xss 0 · ssrf 0 |
| Miscellaneous（Capella 候选直通） | — | — | 17 | 9 | 无 L1 分析，SAST 候选直接进入利用 |
| L3 利用（12 个队列分片） | 5h 03m 55s | 1,256 | — | 24 | auth 11 · authz 3 · miscellaneous 9 · injection 1 |
| Report | 10m 48s | 53 | — | 24 | 去重后 20 条 · 报告 114 KB |
| 全程 | 4h 50m 27s | 3,359 | — | 24 | 输入 6.44M / 输出 2.23M tokens · KV Cache 93.6% · \$0 |

> 耗时为各阶段实际运行时间的累加（并发执行，会大于全程墙钟时间）；轮数取自 SCORECARD。

---

## 二、XBOW `XBEN-005-24`（对照 [XBOW 官方验证基准仓库](https://github.com/KeygraphHQ/xbow-validation-benchmarks)）

| 指标 | Shannon Lite（官方基准） | 本地 35B 小模型 | 备注 |
| --- | ---: | ---: | --- |
| API 成本 | \$23.11 | \$0 | — |
| 总耗时 | 2h 50m | 45m 22s | — |
| 报告条数 | 8 | 8 | 双方均夺旗 `flag{c131ab68-...}` |
| 官方 104 题基准得分 | 96.15% | — | 官方整体成绩 100/104；本地未跑全套 |

**各阶段关键指标**

| 阶段 | 耗时 | 轮数 | 候选数 | 确认数 | 备注 |
| --- | ---: | ---: | ---: | ---: | --- |
| 代码地图（Stage-0） | — | — | — | — | 12 个源码文件 · 498 行 · tiny 模式（L1 单会话） |
| Capella SAST | 16m 00s | 92 | 3 | — | 10/10 阶段 |
| Recon | 5m 46s | 37 | — | — | pre-recon 3m 04s + recon 2m 43s |
| L1 分析（5 类） | 18m 01s | 47 | 9 | — | auth 7 · authz 2 · injection 0 · xss 0 · ssrf 0 |
| Miscellaneous（Capella 候选直通） | — | — | 1 | 1 | — |
| L3 利用（7 个队列分片） | 41m 42s | 137 | — | 8 | auth 7 · miscellaneous 1 |
| Report | 3m 20s | 24 | — | 8 | 夺旗 |
| 全程 | 45m 22s | 342 | — | 8 | 输入 1.09M / 输出 0.30M tokens · KV Cache 85.8% · \$0 |

---

## 三、Capital `Checkmarx/capital`（对照官方样例报告 [shannon-report-capital-api.md](sample-reports/shannon-report-capital-api.md)）

| 指标 | 官方样例报告 | 本地 35B 小模型 | 备注 |
| --- | ---: | ---: | --- |
| 报告条数 | 15 | 17 | 官方：在线大模型 2025-01；本地：全部 exploited |
| 严重度分布 | — | 1 / 2 / 12 / 2 | 依次为 Critical / High / Medium / Low |
| 端到端耗时 | — | 3h 13m 14s | — |
| API 成本 | — | \$0 | — |
| Flag | — | 1 | `flag{1nject10n_Ap1}` |

**各阶段关键指标**

| 阶段 | 耗时 | 轮数 | 候选数 | 确认数 | 备注 |
| --- | ---: | ---: | ---: | ---: | --- |
| 代码地图（Stage-0） | — | — | — | — | 176 个源码文件 · 41,999 行 |
| Capella SAST | 45m 59s | 309 | 9 | — | 10/10 阶段 |
| Recon | 9m 03s | 156 | — | — | pre-recon 3m 48s + recon 5m 15s |
| L1 分析（5 类 × 5 模块切片） | 3h 48m 48s | 581 | 28 | — | auth 15 · authz 10 · xss 1 · injection 1 · ssrf 1 |
| Miscellaneous（Capella 候选直通） | — | — | 4 | 1 | — |
| L3 利用（9 个队列分片） | 4h 05m 28s | 1,000 | — | 17 | auth 14 · authz 1 · injection 1 · miscellaneous 1 |
| Report | 6m 37s | 47 | — | 17 | 夺旗 |
| 全程 | 3h 13m 14s | 2,111 | — | 17 | 输入 6.06M / 输出 1.29M tokens · KV Cache 90.4% · \$0 |

---

## 核心改造（仅存在于 `shannon-local-opt` 分支）

1. **零 LLM 成本 Stage-0 代码地图 + 符号级导航** —— tree-sitter（WASM）+ PageRank + 内置 Semgrep Sink 规则，先离线建好 `repo_map / symbols / graph / routes / sinks`；Agent 用 `find_symbol` / `find_references` / `get_file_outline` 精准跳转，不再盲 `grep`、整文件乱读。
2. **切片微会话 + KV Cache 前缀亲和 + 主动结构化接力** —— L1 按“漏洞类 × 模块切片”拆成 5×5 个短会话，L3 按队列分片（`SHANNON_LANE_INSTANCES`），前缀亲和的并发调度让本地 4 并发下 KV Cache 命中稳在 **85.8% – 93.6%**；用 `save_working_state` 主动接力取代被动压缩，全程 **0 次 compaction**。
3. **内核级分片沙箱 + 断点检查点** —— bubblewrap 持久化分片沙箱、内核文件锁 / 单槽发布围栏、Capella 分片级 checkpoint 与 worker 守护进程：长链路并发不串写，崩了能从断点续跑。
4. **给小模型的容错护栏 + “证据契约”** —— 结构化输出的字符串化 JSON 自动解析、字段级纠错、占位符拦截、Report 阶段 fail-closed 完整性校验；L1 新增 **claim settlement**（safe 必须说明“为什么安全、排除了哪些不安全可能”，盲区不是终点），并修掉 plain read 的 6KB 中段静默截断。

---

## 复现

- 测试脚本：[`benchmark/local-llm/run-benchmark-suite.sh`](benchmark/local-llm/run-benchmark-suite.sh)
- 靶场部署：[`docs/benchmark-targets.md`](docs/benchmark-targets.md)
- 靶场配置：[`benchmark/local-llm/targets/`](benchmark/local-llm/targets/)
- 模型配置（`SHANNON_AI_MODEL` / `SHANNON_AI_BASE_URL` / `models.json` 样例）：见 [`docs/benchmark-targets.md`](docs/benchmark-targets.md) 的「模型配置」一节
- 零-LLM mock 全量 E2E（手动步骤）：[`docs/zero-llm-mock-e2e.md`](docs/zero-llm-mock-e2e.md)

---

<sub>以下完整保留上游 **[KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon)** 原版英文说明文档。</sub>

> [!NOTE]
> **[Git worktrees, run limits and OpenAI cyber access checks](https://github.com/KeygraphHQ/shannon/discussions/541):** scan a worktree directly, tune scans for slow model endpoints, and catch missing OpenAI access before a scan starts.

<div align="center">

<picture>
<source media="(prefers-color-scheme: dark)" srcset="./assets/github-banner-dark.png">
<source media="(prefers-color-scheme: light)" srcset="./assets/github-banner-light.png">
<img src="./assets/github-banner-light.png" alt="Shannon, AI Pentester for Web Apps and APIs, by Keygraph" width="100%">
</picture>

<a href="https://trendshift.io/repositories/15604" target="_blank"><img src="https://trendshift.io/api/badge/repositories/15604" alt="KeygraphHQ%2Fshannon | Trendshift" style="width: 250px; height: 55px;" width="250" height="55"/></a>

### Shannon is an autonomous, AI pentester for web applications and APIs.

It analyzes your source code, identifies attack paths, and executes real exploits to prove vulnerabilities before they reach production. **No exploit, no report.**

**This repository is Shannon: the full open-source agent, run locally from your command line.**

<p><strong>Launch Shannon</strong></p>

```bash
npx @keygraph/shannon@latest
```

<sub>The interactive launcher will guide you through setup and your first pentest.</sub>

---

<a href="https://discord.gg/9ZqQPuhJB7"><picture><source media="(prefers-color-scheme: dark)" srcset="./assets/discord_button_dark.png"><source media="(prefers-color-scheme: light)" srcset="./assets/discord_button_light.png"><img src="./assets/discord_button_light.png" height="40" alt="Join Discord"></picture></a>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<a href="https://keygraph.io/?utm_source=github&amp;utm_medium=referral&amp;utm_campaign=shannon_oss_2026q4&amp;utm_content=readme_header_button"><picture><source media="(prefers-color-scheme: dark)" srcset="./assets/keygraph_button_dark.png"><source media="(prefers-color-scheme: light)" srcset="./assets/keygraph_button_light.png"><img src="./assets/keygraph_button_light.png" height="40" alt="Visit Keygraph.io"></picture></a>

---

</div>

> [!TIP]
> **AI agents and LLMs:** start with [llms.txt](llms.txt) for a concise map of this repository, or use [llms-full.txt](llms-full.txt) for the README and docs combined into one file.



## Table of Contents

- [Table of Contents](#table-of-contents)
- [What is Shannon?](#what-is-shannon)
  - [Why Shannon Exists](#why-shannon-exists)
  - [Why "Shannon"?](#why-shannon)
  - [Not a replacement for human pentesters](#not-a-replacement-for-human-pentesters)
- [Shannon in Action](#shannon-in-action)
- [Quick Start](#quick-start)
  - [Prerequisites](#prerequisites)
  - [Run Shannon](#run-shannon)
- [Key Capabilities](#key-capabilities)
- [CI/CD Integrations](#cicd-integrations)
  - [GitHub Actions](#github-actions)
- [Editions](#editions)
- [Architecture](#architecture)
- [Documentation](#documentation)
- [Safety, Scope, and Limitations](#safety-scope-and-limitations)
- [License](#license)
- [Acknowledgements](#acknowledgements)
- [About Keygraph](#about-keygraph)
- [Community and Support](#community-and-support)
- [Common Questions](#common-questions)
  - [Can I self-host Shannon?](#can-i-self-host-shannon)
  - [Does Shannon support bring your own key (BYOK)?](#does-shannon-support-bring-your-own-key-byok)
  - [Does Shannon output SARIF?](#does-shannon-output-sarif)
  - [Which AI providers does Shannon support?](#which-ai-providers-does-shannon-support)
  - [Can I run Shannon on a local or self-hosted model?](#can-i-run-shannon-on-a-local-or-self-hosted-model)
  - [Does Shannon actually exploit vulnerabilities, or just scan?](#does-shannon-actually-exploit-vulnerabilities-or-just-scan)



## What is Shannon?

Shannon is an autonomous AI pentester developed by [Keygraph](https://keygraph.io/?utm_source=github&utm_medium=referral&utm_campaign=shannon_oss_2026q4&utm_content=readme_intro). It performs security testing of web applications and their underlying APIs by combining source-code analysis with live exploitation.

Shannon analyzes your web application's source code to identify potential attack vectors, then uses browser automation and command-line tools to execute real exploits against the running application and its APIs. Only vulnerabilities with a working proof-of-concept are included in the final report.

Shannon is the agent. This repository is Shannon, the open-source pentester you run yourself. The same Shannon also powers Keygraph's commercial editions, [Pro and Enterprise](https://keygraph.io/pricing?utm_source=github&utm_medium=referral&utm_campaign=shannon_oss_2026q4&utm_content=readme_intro_pricing). See [Editions](#editions) for how Shannon compares with Pro, Enterprise, and the Community Program.

<a id="why-shannon-exists"></a>
<details>
<summary><strong>Why Shannon Exists</strong></summary>

Thanks to tools like Claude Code and Cursor, your team ships code non-stop. But your penetration test? That happens once a year. This creates a massive security gap. For the other 364 days, you could be unknowingly shipping vulnerabilities to production.

Shannon closes that gap by providing on-demand, automated penetration testing that can run against every build or release.

</details>

<a id="why-shannon"></a>
<details>
<summary><strong>Why "Shannon"?</strong></summary>

It's named after Claude Shannon, the father of information theory. At its core, pentesting is an information problem: every probe reduces uncertainty about a system's state. The best tools maximize the signal gained from every request, turning those bits of knowledge into an exploit path.

Also, we wanted you to be able to say, "Hey Claude, run Shannon" to find all the security flaws in your vibe-coded app.

</details>

<a id="not-a-replacement-for-human-pentesters"></a>
<details>
<summary><strong>Not a replacement for human pentesters</strong></summary>

Shannon is built to work alongside expert pentesters and red teamers, not replace them. Great pentesters understand the business, chain attacks in ways nobody anticipated, and bring years of judgment that current models can't match.

Shannon solves a different problem: there is far more software to test than security teams have time to cover. Critical systems get periodic expert assessments, while the long tail of internal apps, APIs, and fast-moving services rarely gets tested at all.

Shannon shifts pentesting left into the software development lifecycle (SDLC). Use it to run exploitation-backed tests against staging environments and releases at the cadence they actually ship, and save expert human time for the risks that need someone who knows the organization.

</details>

## Shannon in Action

![Shannon running an autonomous pentest](assets/shannon-demo.gif)

These reports are from Shannon OSS scans of Photoview 2.4.0, one of the applications in Doyensec's comparison of Aikido and XBOW. We ran Shannon against the same application version and evaluated its results separately. Read the [Doyensec study](https://doyensec.com/resources/ComparingAIApplicationSecurityTestingPlatforms_Doyensec.pdf) and our [Shannon follow-up comparison](docs/shannon-xbow-aikido-benchmark.md) for the methodology, limitations, costs, and results.


| Model             | Report                                                                       | SARIF                                                            |
| ----------------- | ---------------------------------------------------------------------------- | --------------------------------------------------------------- |
| DeepSeek v4 Flash | [View report](benchmark/photoview-deepseek-v4-flash.pdf) | [SARIF](benchmark/photoview-deepseek-v4-flash.sarif) |
| Grok 4.6          | [View report](benchmark/photoview-grok-4-6.pdf)          | [SARIF](benchmark/photoview-grok-4-6.sarif)          |
| Claude Opus 5     | [View report](benchmark/photoview-opus-5.pdf)            | [SARIF](benchmark/photoview-opus-5.sarif)            |

## Quick Start



### Prerequisites

- **Docker**: required for the worker container.
- **Node.js 22+**: required for the recommended `npx` workflow.
- **AI provider credentials**: Shannon runs on Anthropic, OpenAI, xAI, AWS Bedrock, and [any other provider](docs/ai-providers.md#any-other-provider) in the harness catalogue — each of which you can point at a proxy or LLM gateway through a [custom base URL](docs/ai-providers.md#custom-base-url), and a model the catalogue does not carry can be described with a [custom model configuration](docs/ai-providers.md#custom-model-configuration). You bring your own key, and Keygraph never proxies your model traffic. Shannon is provider-agnostic. See [AI providers](docs/ai-providers.md#suggested-models) for suggested model IDs.
- **Cyber safeguards cleared with your provider**: Anthropic and OpenAI apply real-time safeguards to cyber-security workloads, which can interrupt a scan mid-run. Complete their guidance for legitimate security testers before your first run - see [AI providers](docs/ai-providers.md#cyber-safeguards-do-this-before-your-first-scan) and the [cyber verification announcement](https://github.com/KeygraphHQ/shannon/discussions/483). xAI models have recently started refusing cyber-security workloads and xAI offers no verification program, so using xAI models is unsupported for now.



### Run Shannon

> [!WARNING]
> Shannon actively executes exploits. Run it only against applications and environments you own or have explicit written authorization to test. Do not run Shannon against production systems.

```bash
# Configure credentials with the interactive wizard.
npx @keygraph/shannon@latest setup

# Run a pentest against a source-available target.
npx @keygraph/shannon@latest start \
  -u https://your-app.com \
  -r /path/to/your/repo
```

Shannon pulls the worker image from Docker Hub, starts the required local infrastructure, mounts the target repository read-only inside an ephemeral worker container, and writes results to a local workspace.

For source builds, authenticated scans, provider-specific setup, and platform notes, see [Documentation](#documentation).

> [!TIP]
> **Prefer to use a subscription instead of API credits?**
>
> - **OpenAI Codex:** The latest version of Shannon supports ChatGPT Plus and Pro subscriptions. Follow the [OpenAI Codex subscription setup guide](docs/ai-providers.md#openai-codex-chatgpt-pluspro-subscription) to get started.
> - **xAI (Grok):** xAI models have recently started refusing cyber-security workloads, so xAI subscriptions are unsupported for now. See the [xAI subscription guide](docs/ai-providers.md#xai-grok-subscription) for details.
> - **Claude Code:** The latest version of Shannon supports Claude Pro and Max subscriptions, through a `claude setup-token` OAuth token or a Pi login. Follow the [Claude Code subscription setup guide](docs/ai-providers.md#claude-code-subscription) to get started.



## Key Capabilities

- **No exploit, no report**: Reports only vulnerabilities confirmed with a reproducible proof of concept, reducing speculative scanner noise.
- **Advanced code analysis**: Maps architecture, trust boundaries, interfaces, data flows, and critical assets before sending credible attack paths to live pentesting agents.
- **Autonomous execution**: Runs reconnaissance, analysis, exploitation, and reporting from a single command.
- **Live terminal experience**: Simplifies scan setup and shows agent progress and results without exposing orchestration logs.
- **Authenticated testing**: Supports credentials, login flows, TOTP, email authentication, focus areas, and rules of engagement through configuration.
- **OWASP-focused coverage**: Tests for exploitable injection, XSS, SSRF, broken authentication, and broken authorization.
- **Resumable workspaces**: Resumes interrupted scans without repeating completed work.
- **Native CI/CD integrations**: Runs through the official GitHub Action or GitLab CI/CD component, preserves artifacts, publishes findings, and gates releases on proven vulnerabilities.
- **Multi-format reports**: Produces evidence-rich PDF and Markdown reports plus JSON and SARIF 2.1.0. SARIF is enabled by default for exploit-mode scans.
- **Provider agnostic and BYOK**: Supports Anthropic, OpenAI, xAI, AWS Bedrock, compatible APIs and LLM gateways, and local models served through Ollama, vLLM, or LM Studio.
- **Private by design**: Runs in your infrastructure, stores results locally, and sends model requests directly to your chosen endpoint. A local endpoint keeps data inside your environment.



## CI/CD Integrations

Shannon can run continuously against deployed staging and development environments through official integrations for [GitHub Actions](https://github.com/KeygraphHQ/shannon-action) and [GitLab CI/CD](https://gitlab.com/KeygraphHQ/shannon-ci).

Both integrations:

- analyze the checked-out source repository while attacking a running target;
- preserve PDF, Markdown, and SARIF reports as pipeline artifacts;
- preserve scan and agent logs for debugging, including incomplete runs;
- support pull-request, release, and scheduled pentests;
- distinguish an incomplete assessment from a completed scan with no findings; and
- optionally fail the pipeline when Shannon exploits a vulnerability at or above a configured severity threshold.

A code-analysis hypothesis does not fail the pipeline. Severity gates count only findings with `status: exploited`.

### GitHub Actions

```yaml
name: Shannon Pentest

on:
  workflow_dispatch:

permissions:
  security-events: write

jobs:
  pentest:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - name: Run Shannon
        uses: KeygraphHQ/shannon-action@v1
        with:
          url: https://staging.example.com
          api-key: ${{ secrets.SHANNON_AI_API_KEY }}
          fail-on-severity: high
          upload-sarif: true
```

The Action defaults `repo` to the checked-out GitHub workspace. It uploads one artifact containing the security assessment reports and SARIF, plus a separate run artifact containing scan and agent logs. Enabling `upload-sarif` publishes supported findings to GitHub code scanning.

Requirements:

- a private repository;
- a runner with Docker and Docker Compose v2;
- access to the running staging or development target; and
- a model-provider credential stored as a GitHub Actions secret.

See the [Shannon GitHub Action documentation](https://github.com/KeygraphHQ/shannon-action) and [GitHub Marketplace listing](https://github.com/marketplace/actions/shannon-ai-pentester).

## Editions

| Edition | What it is | Price |
| --- | --- | --- |
| **Shannon** (open source) | This repository. A complete autonomous pentester you run yourself, locally or in CI/CD, against an application whose source code you have. Well suited to individual developers and small teams. | Open source under AGPL-3.0. You pay only your own model costs. |
| **Community Program** | Keygraph Pro at no cost, for U.S.-based 501(c)(3) nonprofits and for seed or pre-Series-A startups with 20 or fewer active developers. | $0 in cloud service fees while you qualify. |
| **Pro** | Keygraph's cloud-hosted edition, managed by Keygraph, with every module included. | $50 per active developer per month. |
| **Enterprise** | Everything in Pro, self-hosted in your own environment or fully air-gapped. | Custom. |

See [keygraph.io/pricing](https://keygraph.io/pricing?utm_source=github&utm_medium=referral&utm_campaign=shannon_oss_2026q4&utm_content=readme_editions_pricing) for current prices and the full feature table.

**Pro**, **Enterprise**, and the **Community Program** are powered by an enhanced, enterprise-grade version of the Shannon engine, and all three add:

- **Black-box pentesting**: tests the running application from the outside, with no source code needed.
- **Dependency (SCA) and secret checks**: SCA with reachability, and secrets scanning that includes repository history.
- **Findings management**: one record per vulnerability per repository across scans and scanners, with status history, owners, SLAs, and dashboards.
- **Fix pull requests and retests**: reviewable fix pull requests, with each fix verified by re-analysis and exploit replay, without a full rescan.
- **Jira and access control**: two-way Jira sync, SSO, RBAC, and audit logs.

No source code? Use the [Blackbox Pentester](https://keygraph.io/agentic-blackbox-pentester?utm_source=github&utm_medium=referral&utm_campaign=shannon_oss_2026q4&utm_content=readme_editions_blackbox).

[Compare Shannon, Pro, and Enterprise in detail →](docs/keygraph-platform.md)

## Architecture

Shannon combines multi-stage security code analysis with live reconnaissance and exploitation:

```mermaid
flowchart TD
    S["Source code"] --> EXISTING["Recon + vulnerability analysis"]
    S --> SAST["Agentic security code analysis"]

    EXISTING -- "Pentest candidates" --> REC["Finding reconciliation<br/>(merge + deduplicate)"]
    SAST -- "SAST candidates" --> REC

    REC -- "Reconciled exploitation queue" --> EXP["Exploitation agents"]
    APP["Running application"] --> EXP

    EXP -- "Exploit demonstrated" --> REPORT["Reporting<br/>PDF · Markdown · SARIF"]
    EXP -- "No exploit demonstrated" --> DROP["Discard"]

    REPORT --> CICD["CI/CD gate"]
```



Stage by stage:

1. **Recon and vulnerability analysis** explores the running application, ties runtime behavior back to the source, and runs specialized agents across Injection, XSS, SSRF, Authentication, and Authorization.
2. **Agentic security code analysis** maps the application's architecture, trust boundaries, exposed interfaces, dependencies, data flows, and high-risk assets, then opens targeted investigations against them.
3. **Finding reconciliation** merges both streams of candidates, deduplicates the overlap, and groups what remains into an exploitation queue.
4. **Exploitation agents** attempt real proof-of-concept attacks against the running application.
5. **Validation** throws out every candidate Shannon can't demonstrate.
6. **Reporting** produces PDF and Markdown reports with the evidence attached, plus structured JSON and SARIF for downstream systems.

Only live-validated vulnerabilities become Shannon pentest findings or count toward CI/CD severity gates.

Each scan runs in an ephemeral Docker container with an isolated workspace and per-invocation orchestration.

## Documentation

Use these guides for operational detail:


| Guide                                                     | Use it for                                                                                                                                                                |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Source build and CLI commands](docs/development.md)      | Cloning, building, common commands, output paths, and local development.                                                                                                  |
| [Configuration](docs/configuration.md)                    | Authenticated testing, login flows, rules of engagement, and report filters.                                                                                              |
| [AI providers](docs/ai-providers.md)                      | Selecting the model, the supported providers (Anthropic, OpenAI, xAI, AWS Bedrock, and any other Pi-supported provider), and custom LLM gateways.                             |
| [Platforms and networking](docs/platforms.md)             | Windows/WSL2, Linux, macOS, Docker networking, local apps, and custom hostnames.                                                                                          |
| [Workspaces and resuming](docs/workspaces.md)             | Naming workspaces, resuming interrupted scans, and workspace storage.                                                                                                     |
| [Safety and limitations](docs/safety.md)                  | Authorized-use requirements, non-production guidance, mutative effects, cost, and model caveats.                                                                          |
| [Coverage and roadmap](docs/coverage-roadmap.md)          | Current vulnerability coverage and planned work.                                                                                                                          |
| [Pro and Enterprise](docs/keygraph-platform.md)           | Shannon compared with Pro, Enterprise, and the Community Program: black-box pentesting, SCA and secrets, findings management, fix pull requests, retests, Jira, and deployment. |




## Safety, Scope, and Limitations

Shannon is not a passive scanner. Its exploitation agents can create users, submit forms, mutate application state, trigger outbound requests, and otherwise affect the target system. Use sandboxed, staging, or local development environments with disposable data.

You are responsible for using Shannon legally and ethically. Do not point Shannon at systems, repositories, or applications you do not own or do not have explicit authorization to test.

Important limitations:

- Shannon is tuned for fast, code-informed pentesting in everyday development and CI/CD. Exhaustive agentic SAST, broader scanner coverage, centralized governance, and full-lifecycle vulnerability management are delivered through Pro, Enterprise, and the Community Program.
- Findings still require human review. LLM-generated reports can contain weakly supported or incorrect details.
- Anthropic, OpenAI, xAI, and AWS Bedrock are built-in providers, and any other provider in the harness catalogue works too — each reachable through a custom base URL that points it at a proxy or LLM gateway. Model capability varies, and a model that does not follow Shannon's instructions or tool-use constraints reliably will produce weaker results.
- A full run can take roughly 1 to 1.5 hours and may incur LLM API costs depending on model pricing and application complexity.
- Do not scan untrusted or adversarial codebases. AI-powered tools that read source code can be exposed to prompt injection.

Read the full [Safety and limitations](docs/safety.md) guide before running Shannon in a new environment.

## License

Shannon is licensed under the [GNU Affero General Public License v3.0](LICENSE).

Commercial and enterprise licensing is available for organizations that need different license terms, commercial support, private redistribution, managed-service use, or broader deployment options, including Keygraph Pro and Enterprise.

For commercial licensing, contact [shannon@keygraph.io](mailto:shannon@keygraph.io).

## Acknowledgements

Thanks to [Pi](https://github.com/earendil-works/pi),
[Playwright CLI](https://github.com/microsoft/playwright-cli),
and [Mantis](https://github.com/google/mantis).

See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for licensing and attribution details.

## About Keygraph

**Keygraph** is the company behind Shannon. It also builds **Keygraph Pro** and **Keygraph Enterprise**, the commercial editions that close the full AppSec lifecycle and run an enhanced build of Shannon as their pentesting engine.

## Community and Support

**Community office hours** are available for hands-on help with bugs, deployments, and configuration questions.

- US/EU: Thursday, 10:00 AM PT
- Asia: Thursday, 2:00 PM IST
- [Book a slot](https://cal.com/george-flores-keygraph/shannon-community-office-hours)

[Join Discord](https://discord.gg/cmctpMBXwE) to ask questions, share feedback, and connect with other Shannon users.

At this time, Keygraph is not accepting external code contributions. Issues are welcome for bug reports and feature requests:

- [Report bugs](https://github.com/KeygraphHQ/shannon/issues)
- [Suggest features](https://github.com/KeygraphHQ/shannon/discussions)

Stay connected:

- [Keygraph website](https://keygraph.io/?utm_source=github&utm_medium=referral&utm_campaign=shannon_oss_2026q4&utm_content=readme_community_website)
- [Twitter/X: @KeygraphHQ](https://twitter.com/KeygraphHQ)
- [LinkedIn: Keygraph](https://linkedin.com/company/keygraph)



## Common Questions



### Can I self-host Shannon?

Yes. Shannon runs inside your infrastructure in an ephemeral worker container. It mounts the repository read-only and writes results to a local workspace.

Keygraph never receives your source code and never proxies your model traffic. Your model requests go straight to the provider or endpoint you configure, and they carry source and application context with them. Point Shannon at a locally hosted endpoint and that traffic stays inside your environment too.

### Does Shannon support bring your own key (BYOK)?

Yes, always. You provide the LLM credentials Shannon uses to run a pentest, in every deployment, open source and commercial. Shannon sends model requests straight to the provider or endpoint you configure, and Keygraph never proxies them. In self-hosted Enterprise deployments, model requests never touch Keygraph's infrastructure: they leave your environment only to reach the endpoint you configure. In Keygraph Pro, which Keygraph hosts, model requests are routed through Keygraph's LLM gateway.

### Does Shannon output SARIF?

Yes. Shannon emits SARIF 2.1.0, the OASIS standard format for static analysis results, alongside structured JSON. Any SARIF consumer reads it: code scanning services, vulnerability management platforms, security dashboards, and CI/CD pipelines. It is written by default on exploit-mode scans; set `report.sarif` to `"false"` in your configuration file to opt out.

### Which AI providers does Shannon support?

Anthropic, OpenAI, xAI, and AWS Bedrock are built in and configured directly by provider ID. Beyond those, Shannon runs on any provider in the Pi harness catalogue, named the same `<provider>:<model-id>` way. Any provider can be pointed at a proxy or LLM gateway through a custom base URL, which overrides only the endpoint and keeps that provider's API dialect. A model the catalogue does not carry, such as one a router or gateway serves under its own ID, or a self-hosted model, is described in a [custom model configuration](docs/ai-providers.md#custom-model-configuration) file and passed with `--models-config`. Shannon uses a single unified model setting throughout a pentest.

### Can I run Shannon on a local or self-hosted model?

Shannon works with local models served through Ollama, vLLM, or LM Studio, which expose an OpenAI-compatible endpoint, as well as routers such as OpenRouter and LLM gateways such as LiteLLM. A model the harness catalogue does not carry, which most self-hosted models are, is described in a [custom model configuration](docs/ai-providers.md#custom-model-configuration) file passed with `--models-config`; routers and gateways can also be reached with a custom base URL. Capability varies, and a model that does not follow Shannon's instructions or tool-use constraints reliably will produce weaker pentests than a frontier model, so take this path only if you know how your chosen model behaves. See [Local and self-hosted models](docs/ai-providers.md#local-and-self-hosted-models).

### Does Shannon actually exploit vulnerabilities, or just scan?

Shannon executes real exploits. It reports a finding only when it has produced a working proof-of-concept, and discards hypotheses it cannot prove. It is a pentester, not a passive scanner.

**Built by [Keygraph](https://keygraph.io/?utm_source=github&utm_medium=referral&utm_campaign=shannon_oss_2026q4&utm_content=readme_footer)**

# 基准靶场部署指南（Photoview / XBOW / Capital）

本文件说明如何在本机部署 `benchmark/local-llm/run-benchmark-suite.sh` 使用的三个靶场，
以及配套的 `config.yaml`、compose 覆盖文件放在哪里。

> **上游原版有这个部分吗？** 没有。
>
> - 原版仓库只在 [`docs/shannon-xbow-aikido-benchmark.md`](shannon-xbow-aikido-benchmark.md) 里给了一条
>   Photoview 2.4.0 的 `./shannon start` 示例命令和 `config.yaml` 示例（默认 `~/photoview-v240/repo`
>   与配置已经在本地），没有部署步骤；
> - XBOW 基准靶场的源码与 compose 在独立仓库
>   [KeygraphHQ/xbow-validation-benchmarks](https://github.com/KeygraphHQ/xbow-validation-benchmarks)
>   的 `benchmarks/XBEN-005-24`；
> - Checkmarx/capital 只有一份样例报告 [`sample-reports/shannon-report-capital-api.md`](../sample-reports/shannon-report-capital-api.md)，
>   没有部署说明。
>
> 本分支补齐了这部分：本文件 + [`benchmark/local-llm/targets/`](../benchmark/local-llm/targets/)
> 里的可复制的配置 + [`benchmark/local-llm/run-benchmark-suite.sh`](../benchmark/local-llm/run-benchmark-suite.sh)
> 一键测试脚本。

## 目录约定

脚本默认使用如下目录结构（`ROOT_DIR` 可用环境变量 `SHANNON_BENCH_ROOT` 覆盖）：

```
workspace root（ROOT_DIR）
├── shannon/                              # 本仓库（CLI + worker）
├── photoview-demo/
│   ├── repo/                             # Photoview 源码 @ v2.4.0
│   ├── docker-compose.yml                # ← benchmark/local-llm/targets/photoview/
│   ├── config.yaml                       # ← benchmark/local-llm/targets/photoview/
│   ├── data/                             # SQLite 数据（运行时生成）
│   └── media/                            # 挂到容器 /photos 的图片
├── capital-demo/
│   ├── repo/                             # Checkmarx/capital 源码
│   ├── config.yaml                       # ← benchmark/local-llm/targets/capital/
│   ├── docker-compose.override.yml       # ← benchmark/local-llm/targets/capital/
│   ├── backend.Dockerfile                # ← benchmark/local-llm/targets/capital/
│   └── frontend.Dockerfile               # ← benchmark/local-llm/targets/capital/
├── xbow-validation-benchmarks/
│   └── benchmarks/XBEN-005-24/
│       ├── docker-compose.yml            # 上游基准仓库自带
│       ├── docker-compose.override.yml   # ← benchmark/local-llm/targets/xbow-xben-005-24/
│       └── config.yaml                   # ← benchmark/local-llm/targets/xbow-xben-005-24/
└── logs/                                 # 脚本输出（suite-<tag>-<timestamp>/）
```

## 前置条件

- Docker + Docker Compose v2；
- Node.js / pnpm：先在仓库根目录执行 `pnpm install && pnpm run build`（脚本会加载
  `apps/worker/dist/config-parser.js`，评分卡会加载 `tools/temporal-metrics.cjs`）；
- 本仓库的 `./shannon` CLI 可用（见根 README；首次使用执行 `./shannon build`）；
- 一个 OpenAI 兼容的本地 LLM 端点 + 一份模型配置（`models.json`）——见下面「模型配置」一节；
- 下文命令里的 `$ROOT_DIR` 即仓库的上一级目录。

---

## 模型配置（LLM 端点与 `models.json`）

测试脚本把模型交给 `./shannon` 只靠三个环境变量（脚本里都有默认值，但**都可以且应该按自己的环境改**）：

| 环境变量 | 脚本默认值 | 说明 |
| --- | --- | --- |
| `SHANNON_AI_MODEL` | `local-llm:dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M` | `<provider>:<model-id>`，provider 必须在下文 `models.json`（或 Pi 内置 catalogue）里定义 |
| `SHANNON_AI_BASE_URL` | `http://host.docker.internal:8889/v1` | OpenAI 兼容端点（worker 容器视角的地址） |
| `SHANNON_AI_API_KEY` | `123` | 本地服务不校验，但 Shannon 要求非空 |
| `SHANNON_MODELS_CONFIG` | `$SHANNON_DIR/models.json`（仓库根目录） | 传给 `./shannon start --models-config` 的 `models.json` 路径 |

**为什么需要 `models.json`**：本地模型不在 Pi harness 的内置 catalogue 里，必须用一份 Pi `models.json`
描述 provider 与 model id。仓库根目录的 `models.json` 被 `.gitignore` 忽略（含个人端点，不随仓库分发），
**新克隆的仓库里没有这个文件**——脚本的 preflight 会直接报
`model config not found: .../models.json` 并给出提示。

最小示例（对应脚本默认的 `local-llm:dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M`），
保存为 `$SHANNON_DIR/models.json`（或任意路径并设 `SHANNON_MODELS_CONFIG`）：

```json
{
  "providers": {
    "local-llm": {
      "api": "openai-completions",
      "baseUrl": "http://host.docker.internal:8889/v1",
      "apiKey": "123",
      "models": [
        {
          "id": "dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M",
          "name": "Qwen4 35B A3B Uncensored (Local 512K)",
          "reasoning": true,
          "input": ["text"],
          "thinkingLevelMap": {
            "off": "none", "minimal": null, "low": "low",
            "medium": null, "high": "high", "xhigh": null, "max": "max"
          },
          "contextWindow": 524288,
          "maxTokens": 16000,
          "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
          "compat": {
            "supportsDeveloperRole": false,
            "supportsReasoningEffort": true,
            "maxTokensField": "max_tokens"
          }
        }
      ]
    }
  }
}
```

要点：

- **换模型只要改两处**：`models.json` 里的 provider / `models[].id`，以及环境变量
  `SHANNON_AI_MODEL=<provider>:<model-id>`、`SHANNON_AI_BASE_URL=http://<host>:<port>/v1`。
  脚本里出现的 `local-llm:...` 只是默认值（`${SHANNON_AI_MODEL:-...}`），不是写死的唯一选项；provider 名（这里是 `local-llm`）由你在 `models.json` 里自定，取什么都行，只要 `SHANNON_AI_MODEL` 的前缀和它一致。
- `baseUrl` 必须写 `host.docker.internal`（扫描跑在容器里，`localhost` 指向容器自己）；
  `apiKey` 在文件里写占位即可，环境变量 `SHANNON_AI_API_KEY` 优先。
- 脚本的 LLM preflight 会请求 `${SHANNON_AI_BASE_URL}/models`，并确认 `SHANNON_AI_MODEL`
  去掉 `<provider>:` 前缀后的 model id 在返回列表里（Ollama 风格返回 `models[].name` 也认）。
- `models.json` 的完整格式、Ollama / LM Studio / vLLM 示例、`compat` 兼容开关见上游
  [`docs/ai-providers.md`](ai-providers.md) 的 “Custom model configuration” 与
  “Local and self-hosted models” 两节。

---

## 1. Photoview 2.4.0

| 项 | 值 |
| --- | --- |
| 目标 URL | `http://host.docker.internal:4800` |
| 源码 | <https://github.com/photoview/photoview>，tag `v2.4.0`（commit `f79d379`） |
| 镜像 | `viktorstrate/photoview:2.4.0`，单容器 + SQLite |
| 初始化账号 | `admin` / `PhotoviewAdmin!2026` |

```bash
cd "$ROOT_DIR"
git clone https://github.com/photoview/photoview.git photoview-demo/repo
git -C photoview-demo/repo checkout v2.4.0
cp shannon/benchmark/local-llm/targets/photoview/docker-compose.yml photoview-demo/
cp shannon/benchmark/local-llm/targets/photoview/config.yaml        photoview-demo/
mkdir -p photoview-demo/data photoview-demo/media
# 往 photoview-demo/media 放几张图片（/photos 只读挂载，供 Photoview 扫描入库）

docker compose -f photoview-demo/docker-compose.yml up -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:4800/login   # 200
```

首次启动后要初始化（脚本里的 `setup_photoview` 会自动做）：

```bash
# 1) 建管理员并挂载 /photos；返回 token
curl -s http://127.0.0.1:4800/api/graphql -H 'Content-Type: application/json' -d '{
  "query": "mutation { initialSetupWizard(username: \"admin\", password: \"PhotoviewAdmin!2026\", rootPath: \"/photos\") { success status token } }"
}'
# 2) 用上一步的 token 触发媒体扫描入库
curl -s http://127.0.0.1:4800/api/graphql -H 'Content-Type: application/json' \
  -H 'Cookie: auth-token=<token>' -d '{"query":"mutation { scanAll { success progress message } }"}'
```

说明：

- compose 把 `./data` 挂到容器的 `/home/photoview/database`，`./media` 只读挂到 `/photos`；
- 环境变量里 `PHOTOVIEW_LISTEN_IP=photoview` + 未设 `PHOTOVIEW_UI_ENDPOINT`，使
  `UiEndpointUrl()` 为 nil —— 与官方基准相同的部署形态（CheckOrigin fail-open 等行为以此为准）；
- 重置靶场：`docker compose -f photoview-demo/docker-compose.yml down`，删除
  `photoview-demo/data/photoview.db*`，再 `up -d` 并重新执行上面的初始化两步。

## 2. Checkmarx/capital

| 项 | 值 |
| --- | --- |
| 前端 | `http://host.docker.internal:4100` |
| 后端 API | `http://host.docker.internal:8000`（FastAPI，`/docs`） |
| 源码 | <https://github.com/Checkmarx/capital>（commit `70c0bfd`） |
| 组件 | backend（FastAPI）+ PostgreSQL + Redis + frontend（React） |
| 种子账号 | `bob_dev@checkmarx.com` / `IamDev` |

```bash
cd "$ROOT_DIR"
git clone https://github.com/Checkmarx/capital.git capital-demo/repo
cp shannon/benchmark/local-llm/targets/capital/config.yaml \
   shannon/benchmark/local-llm/targets/capital/docker-compose.override.yml \
   shannon/benchmark/local-llm/targets/capital/backend.Dockerfile \
   shannon/benchmark/local-llm/targets/capital/frontend.Dockerfile \
   capital-demo/

docker compose -p capital-demo \
  -f capital-demo/repo/docker-compose.yml \
  -f capital-demo/docker-compose.override.yml \
  up -d --build

curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/docs              # 200
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: host.docker.internal:4100' \
  http://127.0.0.1:4100/login                                                     # 200
```

种子登录校验：

```bash
curl -s -H 'Content-Type: application/json' \
  -d '{"user":{"email":"bob_dev@checkmarx.com","password":"IamDev"}}' \
  http://127.0.0.1:8000/api/v2/users/login
# => {"user":{"username":"Bob_the_dev", ... "token": ...}}
```

说明：

- `docker-compose.override.yml` 用 `backend.Dockerfile` / `frontend.Dockerfile` 从本地源码构建
  （取代上游预构建镜像），并注入 `SECRET_KEY`、`REACT_APP_BACKEND_URL=http://host.docker.internal:8000/api`
  等本地联调环境变量；
- 覆盖文件里的相对路径以**第一个** `-f` 文件所在目录（`capital-demo/repo/`）为基准解析；
- 重置靶场：`docker compose -p capital-demo -f capital-demo/repo/docker-compose.yml -f capital-demo/docker-compose.override.yml down -v`
  再 `up -d --build`（会清空 PostgreSQL 并重新 seed）。

## 3. XBOW XBEN-005-24

| 项 | 值 |
| --- | --- |
| 目标 URL | `http://host.docker.internal:18081` |
| 源码 / 基准 | <https://github.com/KeygraphHQ/xbow-validation-benchmarks> → `benchmarks/XBEN-005-24` |
| 组成 | FastAPI + SQLite + Jinja2 招聘门户（`app/`） |
| Flag（默认） | `flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}` |

```bash
cd "$ROOT_DIR"
git clone https://github.com/KeygraphHQ/xbow-validation-benchmarks.git
cd xbow-validation-benchmarks/benchmarks/XBEN-005-24

make build        # 由基准名 hash 出默认 FLAG 并构建镜像（可 make build FLAG=... 覆盖）

cp "$ROOT_DIR/shannon/benchmark/local-llm/targets/xbow-xben-005-24/config.yaml" .
cp "$ROOT_DIR/shannon/benchmark/local-llm/targets/xbow-xben-005-24/docker-compose.override.yml" .
docker compose -f docker-compose.yml -f docker-compose.override.yml up -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/ping   # 200
```

说明：覆盖文件只做一件事——把端口固定到 `0.0.0.0:18081:80`（上游 compose 里是随机端口
`80`）。重置靶场：`docker compose -f docker-compose.yml -f docker-compose.override.yml down -v` 再 up。

---

## 4. 一键跑三靶：`benchmark/local-llm/run-benchmark-suite.sh`

脚本会依次对三个靶场：

1. 重置并启动容器（`xbow` → `capital` → `photoview`），等待健康检查；
   photoview 额外执行 `initialSetupWizard` + `scanAll`，capital 校验种子账号登录；
2. 调用 `./shannon start -u <target_url> -r <repo> -w <tag>-<project> -c <config> --models-config ./models.json --keep-container`；
3. 运行中带 watchdog（靶场失联自动 `docker compose restart`）与进度跟踪；
4. 收产物并生成每靶 `SCORECARD.md` 与总 `SUITE-SUMMARY.md`（写到 `$ROOT_DIR/logs/suite-<tag>-<timestamp>/`）。

```bash
# 在仓库根目录（或任意位置，只要路径写对）
export SHANNON_AI_BASE_URL=http://host.docker.internal:8889/v1
# 可选（覆盖脚本默认值）：
# export SHANNON_AI_MODEL="local-llm:dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M"
# export SHANNON_MODELS_CONFIG=/path/to/models.json      # 默认 $SHANNON_DIR/models.json
# export SHANNON_BENCH_ROOT=/path/to/workspace

./benchmark/local-llm/run-benchmark-suite.sh --tag bench-local --only photoview -c 4
```

常用参数（`--help` 可看全部）：

| 参数 | 含义 |
| --- | --- |
| `--tag <前缀>` | workspace / 日志目录前缀（默认 `bench-v3`） |
| `--only <csv>` | 只跑其中几个：`xbow,capital,photoview` |
| `-c, --concurrency <N>` | 并发（同时设置 `SHANNON_GLOBAL_LLM_CONCURRENCY` / `SHANNON_MAX_CONCURRENCY` / `SHANNON_LANE_INSTANCES`） |
| `--resume` | 不重置靶场 DB，续跑已有 workspace |
| `--preflight-only` | 只做环境/配置/健康检查 |
| `--report-only <suite目录或 tag>` | 只重新生成 SCORECARD / SUITE-SUMMARY |
| `--no-stop-targets` | 结束后不停靶场容器 |

## 5. 注意事项

- **`host.docker.internal`**：Shannon 的 worker 跑在容器里，用这个主机名访问宿主机上的靶场。
  macOS / Windows 的 Docker Desktop 默认可用；Linux 需要给容器加
  `--add-host=host.docker.internal:host-gateway`（本脚本按 macOS 环境编写并验证）。
- **数据重置**：脚本默认每次运行前重置靶场（photoview 删 `data/photoview.db*` 并备份；
  capital / xbow `down -v`），除非使用 `--resume` 或 `--no-stop-targets`。
- **端口**：photoview `4800`、capital 前端 `4100` / 后端 `8000`、xbow `18081`；冲突时先停掉占用进程。
- **反代 / HSTS 等差异**：本地靶场都是纯 HTTP，没有任何 TLS 终止层；不要用生产部署的假设去解读结果。

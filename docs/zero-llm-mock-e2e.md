# 零-LLM Mock 全量 E2E（手动执行）

不调用任何真实 LLM，用 `tools/mock-llm-server.mjs`（一个 fixture 驱动的 OpenAI 兼容 mock 服务）+
一份已完成的 workspace（下面用 v8 的 photoview）当"答案库"，让 `./shannon start` 完整跑通一条
workflow：pre-recon → recon → Capella SAST → 5 类 L1 分析 → 对账 → exploit lanes → report。

- 耗时约 35 秒，`$0`，不烧 token；适合改完 worker / collector / prompt 后的端到端冒烟。
- 与 [`tools/l1-settlement-v8-replay.test.mjs`](../tools/l1-settlement-v8-replay.test.mjs) 不同：
  那个是纯函数回放（不经过 workflow、不起 mock 服务）；本文是从 `./shannon start` 跑完整流水线。
- 与 Studio 的 `zero_llm_e2e` dispatch 也不同：那是一条独立的 Studio API 路径，不在本文范围。

## 前置条件

- Docker 在跑；`shannon-temporal` 容器在跑（`docker ps | grep shannon-temporal`，UI `http://127.0.0.1:8233` 可开）。
- 已有 `shannon-worker:latest` 镜像；改过 worker 源码要先重建：`./shannon build`。
- Photoview 靶场（源码 + compose）已按 [`docs/benchmark-targets.md`](benchmark-targets.md) 部署在
  `$ROOT_DIR/photoview-demo/`（即仓库的上级目录下）。
- fixture：`workspaces/bench-v8-photoview/.shannon`，需要里面有：
  - `deliverables/`（是 git 仓库；其历史里要有各 `*_exploitation_queue.json` 的 producer 版本，ID 形如 `AUTH-VULN-NN`）
  - `capella/stages/*.json`、`reconciliation/<class>/01-supplemental-observations-*.json`
  - `deliverables/report.json`（report 阶段的模板）

## 步骤

以下都在仓库根目录（`shannon/`）执行。`$ROOT_DIR` = 仓库的上一级目录。

### 1. 起靶场（Photoview）

```bash
docker compose -f "$ROOT_DIR/photoview-demo/docker-compose.yml" up -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:4800/login     # 期望 200
```

### 2. 起 mock LLM 服务（终端 A，保持前台运行）

```bash
mkdir -p /tmp/mock-e2e
node tools/mock-llm-server.mjs \
  --fixture-dir "$PWD/workspaces/bench-v8-photoview/.shannon" \
  --host 0.0.0.0 --port 13500 \
  --log-file /tmp/mock-e2e/ndjson.log
# 打印 {"status":"listening","host":"0.0.0.0","port":13500,...} 即成功
```

验证：`curl -s http://127.0.0.1:13500/v1/models` → `{"object":"list","data":[{"id":"mock-model",...}]}`。

### 3. 写 mock 用的 `models.json`

```bash
cat > /tmp/mock-e2e/mock-models.json <<'EOF'
{
  "providers": {
    "mock-openai": {
      "api": "openai-completions",
      "baseUrl": "http://host.docker.internal:13500/v1",
      "apiKey": "mock-key",
      "models": [{
        "id": "mock-model",
        "name": "Studio Zero-LLM Mock Model",
        "reasoning": true,
        "input": ["text"],
        "thinkingLevelMap": { "off": "none", "minimal": null, "low": "low", "medium": null, "high": "high", "xhigh": null, "max": "max" },
        "contextWindow": 200000,
        "maxTokens": 32768,
        "compat": { "supportsDeveloperRole": false, "supportsReasoningEffort": true, "maxTokensField": "max_tokens" }
      }]
    }
  }
}
EOF
```

### 4. 跑 `./shannon start`（终端 B）

```bash
cd "$ROOT_DIR/shannon"

SHANNON_AI_MODEL=mock-openai:mock-model \
SHANNON_AI_BASE_URL=http://host.docker.internal:13500/v1 \
SHANNON_AI_API_KEY=mock-key \
SHANNON_GLOBAL_LLM_CONCURRENCY=4 SHANNON_MAX_CONCURRENCY=4 SHANNON_LANE_INSTANCES=4 \
./shannon start \
  -u http://host.docker.internal:4800 \
  -r "$ROOT_DIR/photoview-demo/repo" \
  -w mock-v8-e2e1 \
  -c "$PWD/benchmark/local-llm/targets/photoview/config.yaml" \
  --models-config /tmp/mock-e2e/mock-models.json \
  --keep-container -f
```

要点：

- `-w` 每次用一个**新名字**（已存在的 workspace 会进 resume 逻辑）；`-f` 跟日志（Ctrl-C 只断跟随，
  要停 workflow 用 `./shannon stop <ws> --yes`）。
- `-c` 也可用 `$ROOT_DIR/photoview-demo/config.yaml`（同一份配置，仓库里带了一份在 `benchmark/local-llm/targets/photoview/`）。
- 期望结果：`Scan COMPLETED`、`Status: completed`、`Duration: 33.6s` 左右、`Total Cost: $0.0000`。

### 5. 看结果

```bash
W=workspaces/mock-v8-e2e1/.shannon
ls "$W/deliverables/report.json" "$W/deliverables/report.sarif"
python3 -c "import json;d=json.load(open('$W/deliverables/report.json'));print(len(d['findings']),[f['finding_id'] for f in d['findings']])"
# 期望约 2 条：INJ-01, INJ-02；report.sarif 约 9.8 KB

tail -40 /tmp/mock-e2e/ndjson.log      # mock 收到的每条请求（阶段路由 + 工具名）
grep -c "AGENT" "$W/workflow.log"      # agent 记录条数
```

### 6. 收尾

```bash
pkill -f "tools/mock-llm-server.mjs"
docker compose -f "$ROOT_DIR/photoview-demo/docker-compose.yml" down --remove-orphans
# 需要时清理 workspace： rm -rf workspaces/mock-v8-e2e1
```

## mock 服务怎么回答（原理速览）

- 按请求里带的 `toolSchemas` 判断当前是哪个阶段，再从 fixture 取对应数据回填：
  pre-recon / recon / Capella（`report_finding`、`record_review_verdict`、`record_viability` …）/
  L1（`submit_exploitation_queue` + 4 个 collector 工具）/ exploit（`add_exploit`）/ report（`add_finding`）。
- provider 叫 `mock-openai`（自定义名，不在 cyber-gated 清单里）→ 不会走 OpenAI/Anthropic/xAI 的
  cyber-access 预检。
- L1 会话里 mock 的 `set_safe_vectors` / `set_blind_spots` 返回空数组 → **不会触发 claim settlement**
  （`workflow.log` 里 `[L1-SETTLEMENT]` 为 0 行）；结案逻辑由
  [`tools/l1-settlement-v8-replay.test.mjs`](../tools/l1-settlement-v8-replay.test.mjs) 覆盖。

## 常见问题

| 现象 | 原因 / 处理 |
| --- | --- |
| `submit_exploitation_queue: ValidationError ... Outside that namespace` | fixture 历史里找不到 producer 命名空间的队列（`AUTH-VULN-NN` 等），mock 退回了最终重编号队列。`loadFixtureBank` 会按类沿 git 历史找第一个 ID 仍为 `<PREFIX>-VULN-NN` 的版本；用标准 `bench-v8-*` workspace 即可 |
| report 阶段 `add_finding validation failed ... http_location` | mock 的 `conformToSchema` 把开放对象折成 `{}` 的 bug（已修：保留 `{ ...src }`） |
| `listen EADDRINUSE :13500` | 旧 mock 进程还在：`pkill -f "tools/mock-llm-server.mjs"` 后重启；改过 mock 代码必须重启才会重新加载 fixture |
| `nohup: ./shannon: Permission denied` 偶发 | 重试一次即可（或先 `./shannon version` 确认可执行） |
| workspace 已存在 | 换 `-w` 名字，或 `./shannon stop <ws> --yes` 后删掉它 |
| 想验别的 workspace 当 fixture | 换 `--fixture-dir`，前提是它有上面的 `deliverables/`(git)、`capella/stages`、`reconciliation`；`bench-v8-capital` 等未验证 |

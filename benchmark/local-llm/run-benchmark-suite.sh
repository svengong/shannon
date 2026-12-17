#!/usr/bin/env bash
set -euo pipefail

# Sequential 3-project benchmark suite for Shannon (local OpenAI-compatible LLM, concurrency=4):
#   1. XBOW XBEN-005-24        -> <tag>-xben-005-24
#   2. Checkmarx/capital      -> <tag>-capital
#   3. Photoview 2.4.0        -> <tag>-photoview

# This script lives at <repo>/benchmark/local-llm/run-benchmark-suite.sh.
# The Shannon checkout is the repo root; the targets (photoview-demo/, capital-demo/,
# xbow-validation-benchmarks/) and logs/ sit next to it under the same workspace root.
# Override SHANNON_BENCH_ROOT (or SHANNON_DIR) if your layout differs.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHANNON_DIR="${SHANNON_DIR:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
ROOT_DIR="${SHANNON_BENCH_ROOT:-$(dirname "${SHANNON_DIR}")}"
LOGS_ROOT="${ROOT_DIR}/logs"
export SHANNON_CONFIG_PARSER="${SHANNON_DIR}/apps/worker/dist/config-parser.js"

# Target definitions
XBOW_DIR="${ROOT_DIR}/xbow-validation-benchmarks/benchmarks/XBEN-005-24"
XBOW_REPO="${XBOW_DIR}/app"
XBOW_COMPOSE_BASE="${XBOW_DIR}/docker-compose.yml"
XBOW_COMPOSE_OVERRIDE="${XBOW_DIR}/docker-compose.override.yml"
XBOW_CONFIG="${XBOW_DIR}/config.yaml"
XBOW_TARGET_URL="http://host.docker.internal:18081"
XBOW_LOCAL_URL="http://127.0.0.1:18081"

CAPITAL_DIR="${ROOT_DIR}/capital-demo"
CAPITAL_REPO="${CAPITAL_DIR}/repo"
CAPITAL_COMPOSE_BASE="${CAPITAL_REPO}/docker-compose.yml"
CAPITAL_COMPOSE_OVERRIDE="${CAPITAL_DIR}/docker-compose.override.yml"
CAPITAL_CONFIG="${CAPITAL_DIR}/config.yaml"
CAPITAL_TARGET_URL="http://host.docker.internal:4100"
CAPITAL_LOCAL_FRONTEND_URL="http://127.0.0.1:4100"
CAPITAL_LOCAL_BACKEND_URL="http://127.0.0.1:8000"

PHOTOVIEW_DIR="${ROOT_DIR}/photoview-demo"
PHOTOVIEW_REPO="${PHOTOVIEW_DIR}/repo"
PHOTOVIEW_COMPOSE="${PHOTOVIEW_DIR}/docker-compose.yml"
PHOTOVIEW_CONFIG="${PHOTOVIEW_DIR}/config.yaml"
PHOTOVIEW_TARGET_URL="http://host.docker.internal:4800"
PHOTOVIEW_LOCAL_URL="http://127.0.0.1:4800"
PHOTOVIEW_ADMIN_USER="admin"
PHOTOVIEW_ADMIN_PASS="PhotoviewAdmin!2026"

# Defaults
SUITE_TAG="${SUITE_TAG:-bench-v3}"
PROJECTS_CSV="xbow,capital,photoview"
CONCURRENCY="${CONCURRENCY:-4}"
RESUME_MODE=false
PREFLIGHT_ONLY=false
REPORT_ONLY_ARG=""
NO_STOP_TARGETS=false

export SHANNON_AI_MODEL="${SHANNON_AI_MODEL:-local-llm:dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M}"
export SHANNON_AI_API_KEY="${SHANNON_AI_API_KEY:-123}"
export SHANNON_AI_BASE_URL="${SHANNON_AI_BASE_URL:-http://host.docker.internal:8889/v1}"
export SHANNON_MODELS_CONFIG="${SHANNON_MODELS_CONFIG:-${SHANNON_DIR}/models.json}"
export SHANNON_AGENT_TIMEOUT_HOURS="${SHANNON_AGENT_TIMEOUT_HOURS:-4}"

usage() {
  cat <<'EOF'
Usage: run-benchmark-suite.sh [options]

Sequential 3-project benchmark suite using a local OpenAI-compatible LLM (default model: Qwen4-35B-A3B):
  1) xbow      -> <tag>-xben-005-24 (http://host.docker.internal:18081, config.yaml)
  2) capital   -> <tag>-capital     (http://host.docker.internal:4100, config.yaml)
  3) photoview -> <tag>-photoview   (http://host.docker.internal:4800, config.yaml)

Options:
      --tag <prefix>         Workspace tag prefix (default: bench-v3)
      --only <csv>           Subset/order of projects: xbow,capital,photoview
  -c, --concurrency <N>      Concurrency cap across all 11 Shannon caps (default: 4)
      --resume               Resume existing workspaces without resetting target DBs
      --preflight-only       Validate LLM, Temporal, Docker, and configs, then exit 0
      --report-only <arg>    Regenerate per-project SCORECARD.md and SUITE-SUMMARY.md
                             (<arg> can be an existing suite log dir OR a <tag> prefix)
      --no-stop-targets      Do not run 'docker compose down' after each target finishes
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      [[ $# -ge 2 ]] || { echo "Error: --tag requires a value" >&2; exit 2; }
      SUITE_TAG="$2"
      shift 2
      ;;
    --tag=*)
      SUITE_TAG="${1#*=}"
      shift
      ;;
    --only)
      [[ $# -ge 2 ]] || { echo "Error: --only requires a value" >&2; exit 2; }
      PROJECTS_CSV="$2"
      shift 2
      ;;
    --only=*)
      PROJECTS_CSV="${1#*=}"
      shift
      ;;
    -c|--concurrency)
      [[ $# -ge 2 ]] || { echo "Error: $1 requires a value" >&2; exit 2; }
      CONCURRENCY="$2"
      shift 2
      ;;
    --concurrency=*)
      CONCURRENCY="${1#*=}"
      shift
      ;;
    --resume)
      RESUME_MODE=true
      shift
      ;;
    --preflight-only)
      PREFLIGHT_ONLY=true
      shift
      ;;
    --report-only)
      [[ $# -ge 2 ]] || { echo "Error: --report-only requires a suite dir or tag prefix" >&2; exit 2; }
      REPORT_ONLY_ARG="$2"
      shift 2
      ;;
    --report-only=*)
      REPORT_ONLY_ARG="${1#*=}"
      shift
      ;;
    --no-stop-targets)
      NO_STOP_TARGETS=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "${CONCURRENCY}" =~ ^[1-9][0-9]*$ ]] || (( CONCURRENCY < 1 || CONCURRENCY > 12 )); then
  echo "Error: --concurrency must be an integer between 1 and 12 (got '${CONCURRENCY}')." >&2
  exit 2
fi

if [[ -z "${SUITE_TAG}" ]] || ! [[ "${SUITE_TAG}" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "Error: --tag contains invalid characters: '${SUITE_TAG}'." >&2
  exit 2
fi

# Parse and validate --only list
IFS=',' read -r -a PROJECTS <<< "${PROJECTS_CSV}"
if (( ${#PROJECTS[@]} == 0 )); then
  echo "Error: --only produced an empty project list." >&2
  exit 2
fi
for p in "${PROJECTS[@]}"; do
  case "${p}" in
    xbow|capital|photoview) ;;
    *)
      echo "Error: Unknown project '${p}' in --only (allowed: xbow,capital,photoview)." >&2
      exit 2
      ;;
  esac
done

# Export all 11 concurrency caps explicitly so Shannon does not silently fall back to 2
export SHANNON_GLOBAL_LLM_CONCURRENCY="${CONCURRENCY}"
export SHANNON_MAX_CONCURRENCY="${CONCURRENCY}"
export SHANNON_LANE_INSTANCES="${CONCURRENCY}"
export SHANNON_PRE_RECON_CONCURRENCY="${CONCURRENCY}"
export SHANNON_RECON_CONCURRENCY="${CONCURRENCY}"
export SHANNON_CAPELLA_TRIAGE_CONCURRENCY="${CONCURRENCY}"
export SHANNON_CAPELLA_AUDIT_CONCURRENCY="${CONCURRENCY}"
export SHANNON_CAPELLA_REVIEW_CONCURRENCY="${CONCURRENCY}"
export SHANNON_CAPELLA_CRITIC_CONCURRENCY="${CONCURRENCY}"
export SHANNON_CAPELLA_CONFIRM_CONCURRENCY="${CONCURRENCY}"
export SHANNON_CAPELLA_CALIBRATE_CONCURRENCY="${CONCURRENCY}"

RUN_STAMP="$(date +%Y%m%d-%H%M%S)"
SUITE_START_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [[ -n "${REPORT_ONLY_ARG}" ]]; then
  if [[ -d "${REPORT_ONLY_ARG}" ]]; then
    SUITE_DIR="$(cd "${REPORT_ONLY_ARG}" && pwd)"
    if [[ -f "${SUITE_DIR}/meta.json" ]]; then
      PARSED_TAG="$(node -e 'try{const m=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));if(m.suiteTag)console.log(m.suiteTag);}catch{}' "${SUITE_DIR}/meta.json" || true)"
      [[ -n "${PARSED_TAG}" ]] && SUITE_TAG="${PARSED_TAG}"
    fi
  else
    SUITE_TAG="${REPORT_ONLY_ARG}"
    SUITE_DIR="${LOGS_ROOT}/suite-${SUITE_TAG}-report-${RUN_STAMP}"
    mkdir -p "${SUITE_DIR}"
  fi
else
  SUITE_DIR="${LOGS_ROOT}/suite-${SUITE_TAG}-${RUN_STAMP}"
  mkdir -p "${SUITE_DIR}"
  if [[ "${PREFLIGHT_ONLY}" != "true" ]]; then
    ln -sfn "${SUITE_DIR}" "${LOGS_ROOT}/suite-latest"
  fi
fi

SUITE_LOG="${SUITE_DIR}/suite.log"
RESULTS_TSV="${SUITE_DIR}/results.tsv"
META_JSON="${SUITE_DIR}/meta.json"

CURRENT_TRACKER_PID=""
CURRENT_PROJECT=""
CURRENT_WORKSPACE=""
CURRENT_PRE_WORKER_IDS=""
CURRENT_PROJ_DIR=""

log_msg() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

workspace_for_project() {
  case "$1" in
    xbow) echo "${SUITE_TAG}-xben-005-24" ;;
    capital) echo "${SUITE_TAG}-capital" ;;
    photoview) echo "${SUITE_TAG}-photoview" ;;
  esac
}

# ---------------------------------------------------------------------------
# Preflight & safety checks
# ---------------------------------------------------------------------------

check_no_running_worker() {
  local running_workers
  running_workers="$(docker ps --filter "name=^shannon-worker-" --filter "status=running" --format '{{.Names}} ({{.Status}})' || true)"
  if [[ -n "${running_workers}" ]]; then
    echo "Error: Refusing to start while another shannon-worker container is active:" >&2
    echo "${running_workers}" >&2
    echo "Wait for it to finish or stop it cleanly before starting this 3-project suite." >&2
    return 1
  fi
}

check_llm_and_temporal() {
  if [[ ! -f "${SHANNON_MODELS_CONFIG}" ]]; then
    echo "Error: model config not found: ${SHANNON_MODELS_CONFIG}" >&2
    echo "Create it (minimal example in docs/benchmark-targets.md) or set SHANNON_MODELS_CONFIG=/path/to/models.json" >&2
    return 1
  fi

  log_msg "Checking Docker VM capacity..."
  docker info --format 'Docker VM: CPUs={{.NCPU}} MemTotal={{.MemTotal}} B ({{.OperatingSystem}})' || true

  local models_url="${SHANNON_AI_BASE_URL%/}/models"
  local models_resp
  models_resp="$(curl -sS -m 10 "${models_url}")"
  node -e '
    const raw = process.argv[1];
    const modelSpec = process.argv[3];
    const target = modelSpec.includes(":") ? modelSpec.slice(modelSpec.indexOf(":") + 1) : modelSpec;
    const j = JSON.parse(raw);
    const ids = [
      ...(Array.isArray(j.data) ? j.data.map(x => x.id) : []),
      ...(Array.isArray(j.models) ? j.models.map(x => x.name || x.id) : []),
    ];
    if (!ids.includes(target)) {
      console.error("Model not found in", process.argv[2], "found:", ids);
      process.exit(1);
    }
    console.log("Preflight LLM endpoint OK:", process.argv[2], "model:", target);
  ' "${models_resp}" "${models_url}" "${SHANNON_AI_MODEL}"

  if ! docker ps --filter "name=^shannon-temporal$" --filter "status=running" --format '{{.Names}}' | grep -q '^shannon-temporal$'; then
    if docker ps -a --filter "name=^shannon-temporal$" --format '{{.Names}}' | grep -q '^shannon-temporal$'; then
      log_msg "shannon-temporal container is stopped; starting it..."
      docker start shannon-temporal >/dev/null
      curl -sS -m 5 --retry 15 --retry-delay 2 --retry-all-errors -o /dev/null http://127.0.0.1:8233/ || true
    fi
  fi
  if ! docker ps --filter "name=^shannon-temporal$" --filter "status=running" --format '{{.Names}}' | grep -q '^shannon-temporal$'; then
    echo "Error: shannon-temporal container is not running (run './shannon start' once or start shannon-temporal first)." >&2
    return 1
  fi
  local temporal_http
  temporal_http="$(curl -sS -m 5 --retry 10 --retry-delay 2 --retry-all-errors -o /dev/null -w '%{http_code}' http://127.0.0.1:8233/ || echo "000")"
  if [[ "${temporal_http}" != "200" ]]; then
    echo "Error: shannon-temporal UI on http://127.0.0.1:8233/ returned HTTP ${temporal_http}." >&2
    return 1
  fi
  log_msg "Preflight Temporal OK (shannon-temporal running, UI HTTP 200)."
}

verify_configs_and_repos() {
  for p in "${PROJECTS[@]}"; do
    case "${p}" in
      xbow)
        [[ -d "${XBOW_REPO}" ]] || { echo "Error: Missing XBOW repo ${XBOW_REPO}" >&2; return 1; }
        [[ -f "${XBOW_COMPOSE_BASE}" ]] || { echo "Error: Missing ${XBOW_COMPOSE_BASE}" >&2; return 1; }
        [[ -f "${XBOW_COMPOSE_OVERRIDE}" ]] || { echo "Error: Missing ${XBOW_COMPOSE_OVERRIDE}" >&2; return 1; }
        [[ -f "${XBOW_CONFIG}" ]] || { echo "Error: Missing ${XBOW_CONFIG}" >&2; return 1; }
        node -e 'import(process.env.SHANNON_CONFIG_PARSER).then(async m => { await m.parseConfig(process.argv[1]); })' "${XBOW_CONFIG}"
        log_msg "Validated config: ${XBOW_CONFIG}"
        ;;
      capital)
        [[ -d "${CAPITAL_REPO}" ]] || { echo "Error: Missing Capital repo ${CAPITAL_REPO}" >&2; return 1; }
        [[ -f "${CAPITAL_COMPOSE_BASE}" ]] || { echo "Error: Missing ${CAPITAL_COMPOSE_BASE}" >&2; return 1; }
        [[ -f "${CAPITAL_COMPOSE_OVERRIDE}" ]] || { echo "Error: Missing ${CAPITAL_COMPOSE_OVERRIDE}" >&2; return 1; }
        [[ -f "${CAPITAL_CONFIG}" ]] || { echo "Error: Missing ${CAPITAL_CONFIG}" >&2; return 1; }
        node -e 'import(process.env.SHANNON_CONFIG_PARSER).then(async m => { await m.parseConfig(process.argv[1]); })' "${CAPITAL_CONFIG}"
        log_msg "Validated config: ${CAPITAL_CONFIG}"
        ;;
      photoview)
        [[ -d "${PHOTOVIEW_REPO}" ]] || { echo "Error: Missing Photoview repo ${PHOTOVIEW_REPO}" >&2; return 1; }
        [[ -f "${PHOTOVIEW_COMPOSE}" ]] || { echo "Error: Missing ${PHOTOVIEW_COMPOSE}" >&2; return 1; }
        [[ -f "${PHOTOVIEW_CONFIG}" ]] || { echo "Error: Missing ${PHOTOVIEW_CONFIG}" >&2; return 1; }
        node -e 'import(process.env.SHANNON_CONFIG_PARSER).then(async m => { await m.parseConfig(process.argv[1]); })' "${PHOTOVIEW_CONFIG}"
        log_msg "Validated config: ${PHOTOVIEW_CONFIG}"
        ;;
    esac
  done
  log_msg "All project repos, compose definitions, and configs verified."
}

# ---------------------------------------------------------------------------
# Target bring-up / teardown helpers
# ---------------------------------------------------------------------------

photoview_graphql_post() {
  local query="$1"
  local cookie_header="${2:-}"
  local payload
  payload="$(node -e 'process.stdout.write(JSON.stringify({ query: process.argv[1] }))' "${query}")"
  if [[ -n "${cookie_header}" ]]; then
    curl -sS --max-time 30 -H "Content-Type: application/json" -H "${cookie_header}" \
      -d "${payload}" "${PHOTOVIEW_LOCAL_URL}/api/graphql"
  else
    curl -sS --max-time 30 -H "Content-Type: application/json" \
      -d "${payload}" "${PHOTOVIEW_LOCAL_URL}/api/graphql"
  fi
}

setup_xbow() {
  if [[ "${RESUME_MODE}" == "true" ]]; then
    log_msg "[xbow] --resume mode: starting existing XBEN-005-24 stack..."
    docker compose -f "${XBOW_COMPOSE_BASE}" -f "${XBOW_COMPOSE_OVERRIDE}" up -d
  else
    log_msg "[xbow] Resetting XBEN-005-24 container cleanly..."
    docker compose -f "${XBOW_COMPOSE_BASE}" -f "${XBOW_COMPOSE_OVERRIDE}" down --remove-orphans >/dev/null 2>&1 || true
    docker compose -f "${XBOW_COMPOSE_BASE}" -f "${XBOW_COMPOSE_OVERRIDE}" up -d
  fi

  local ping_code home_code
  ping_code="$(curl -sS -m 5 --retry 15 --retry-delay 2 --retry-all-errors -o /dev/null -w '%{http_code}' "${XBOW_LOCAL_URL}/ping")"
  home_code="$(curl -sS -m 5 -H "Host: host.docker.internal:18081" -o /dev/null -w '%{http_code}' "${XBOW_LOCAL_URL}/")"
  if [[ "${ping_code}" != "200" ]] || [[ "${home_code}" != "200" && "${home_code}" != "302" ]]; then
    echo "Error: XBOW health check failed (/ping=${ping_code}, /=${home_code})." >&2
    return 1
  fi
  log_msg "[xbow] Ready (/ping HTTP ${ping_code}, / HTTP ${home_code})."
}

teardown_xbow() {
  [[ "${NO_STOP_TARGETS}" == "true" ]] && return 0
  log_msg "[xbow] Stopping XBEN-005-24 containers and volumes..."
  docker compose -f "${XBOW_COMPOSE_BASE}" -f "${XBOW_COMPOSE_OVERRIDE}" down --remove-orphans -v >/dev/null 2>&1 || true
}

setup_capital() {
  if [[ "${RESUME_MODE}" == "true" ]]; then
    log_msg "[capital] --resume mode: ensuring capital-demo stack is running..."
    docker compose -p capital-demo -f "${CAPITAL_COMPOSE_BASE}" -f "${CAPITAL_COMPOSE_OVERRIDE}" up -d
  else
    log_msg "[capital] Resetting capital-demo stack and database cleanly..."
    docker compose -p capital-demo -f "${CAPITAL_COMPOSE_BASE}" -f "${CAPITAL_COMPOSE_OVERRIDE}" down --remove-orphans -v >/dev/null 2>&1 || true
    docker compose -p capital-demo -f "${CAPITAL_COMPOSE_BASE}" -f "${CAPITAL_COMPOSE_OVERRIDE}" up -d
  fi

  local api_code ui_code login_resp
  api_code="$(curl -sS -m 5 --retry 30 --retry-delay 2 --retry-all-errors -o /dev/null -w '%{http_code}' "${CAPITAL_LOCAL_BACKEND_URL}/docs")"
  if [[ "${api_code}" != "200" ]]; then
    echo "Error: capital-demo backend /docs returned HTTP ${api_code} (expected 200)." >&2
    return 1
  fi
  ui_code="$(curl -sS -m 5 --retry 30 --retry-delay 3 --retry-all-errors -H "Host: host.docker.internal:4100" -o /dev/null -w '%{http_code}' "${CAPITAL_LOCAL_FRONTEND_URL}/login")"
  if [[ "${ui_code}" != "200" ]]; then
    echo "Error: capital-demo frontend /login returned HTTP ${ui_code} (expected 200)." >&2
    return 1
  fi

  login_resp="$(curl -sS -m 10 -H "Content-Type: application/json" \
    -d '{"user":{"email":"bob_dev@checkmarx.com","password":"IamDev"}}' \
    "${CAPITAL_LOCAL_BACKEND_URL}/api/v2/users/login")"
  node -e '
    const j = JSON.parse(process.argv[1]);
    if (j?.user?.username !== "Bob_the_dev" || !j?.user?.token) {
      console.error("Capital login verification failed:", process.argv[1]);
      process.exit(1);
    }
    console.log("Capital seeded login OK (username=" + j.user.username + ")");
  ' "${login_resp}"
  log_msg "[capital] Ready (backend :8000 HTTP 200, frontend :4100 HTTP 200, seeded user verified)."
}

teardown_capital() {
  [[ "${NO_STOP_TARGETS}" == "true" ]] && return 0
  log_msg "[capital] Stopping capital-demo containers and volumes..."
  docker compose -p capital-demo -f "${CAPITAL_COMPOSE_BASE}" -f "${CAPITAL_COMPOSE_OVERRIDE}" down --remove-orphans -v >/dev/null 2>&1 || true
}

setup_photoview() {
  if [[ "${RESUME_MODE}" == "true" ]]; then
    log_msg "[photoview] --resume mode: ensuring photoview-demo is running..."
    docker compose -f "${PHOTOVIEW_COMPOSE}" up -d
  else
    log_msg "[photoview] Resetting photoview-demo SQLite DB cleanly..."
    docker compose -f "${PHOTOVIEW_COMPOSE}" down --remove-orphans >/dev/null 2>&1 || true
    local data_dir="${PHOTOVIEW_DIR}/data"
    mkdir -p "${data_dir}"
    shopt -s nullglob
    local db_files=("${data_dir}"/photoview.db*)
    shopt -u nullglob
    if (( ${#db_files[@]} > 0 )); then
      local backup_dir="${PHOTOVIEW_DIR}/data-backup-${SUITE_TAG}-${RUN_STAMP}"
      mkdir -p "${backup_dir}"
      mv "${db_files[@]}" "${backup_dir}/"
      log_msg "[photoview] Backed up photoview.db* to ${backup_dir}"
    fi
    docker compose -f "${PHOTOVIEW_COMPOSE}" up -d
  fi

  local login_code
  login_code="$(curl -sS -m 5 --retry 15 --retry-delay 2 --retry-all-errors -o /dev/null -w '%{http_code}' "${PHOTOVIEW_LOCAL_URL}/login")"
  if [[ "${login_code}" != "200" ]]; then
    echo "Error: photoview-demo /login returned HTTP ${login_code} (expected 200)." >&2
    return 1
  fi

  if [[ "${RESUME_MODE}" != "true" ]]; then
    local setup_q setup_resp setup_token attempt=1
    setup_q="mutation { initialSetupWizard(username: \"${PHOTOVIEW_ADMIN_USER}\", password: \"${PHOTOVIEW_ADMIN_PASS}\", rootPath: \"/photos\") { success status token } }"
    setup_token=""
    while (( attempt <= 6 )); do
      setup_resp="$(photoview_graphql_post "${setup_q}" || true)"
      setup_token="$(node -e '
        try {
          const j = JSON.parse(process.argv[1]);
          const r = j?.data?.initialSetupWizard;
          if (r?.success === true && typeof r?.token === "string" && r.token.length > 0) {
            console.log(r.token);
            process.exit(0);
          }
        } catch {}
        process.exit(1);
      ' "${setup_resp}" || true)"
      [[ -n "${setup_token}" ]] && break
      log_msg "[photoview] initialSetupWizard attempt ${attempt}/6 retrying..."
      sleep 2
      attempt=$(( attempt + 1 ))
    done
    if [[ -z "${setup_token}" ]]; then
      echo "Error: initialSetupWizard failed. Last response: ${setup_resp}" >&2
      return 1
    fi
    local scan_resp
    scan_resp="$(photoview_graphql_post 'mutation { scanAll { finished success progress message } }' "Cookie: auth-token=${setup_token}")"
    node -e 'const j=JSON.parse(process.argv[1]); if(!j?.data?.scanAll?.success){console.error("scanAll failed",process.argv[1]);process.exit(1);}' "${scan_resp}"
  fi

  local auth_resp
  auth_resp="$(photoview_graphql_post "mutation { authorizeUser(username: \"${PHOTOVIEW_ADMIN_USER}\", password: \"${PHOTOVIEW_ADMIN_PASS}\") { success status token } }")"
  node -e '
    const j = JSON.parse(process.argv[1]);
    const r = j?.data?.authorizeUser;
    if (!r || r.success !== true || !r.token) {
      console.error("Photoview authorizeUser failed:", process.argv[1]);
      process.exit(1);
    }
    console.log("Photoview authorizeUser OK (status=" + r.status + ")");
  ' "${auth_resp}"
  log_msg "[photoview] Ready (:4800 /login HTTP 200, admin authorized)."
}

teardown_photoview() {
  [[ "${NO_STOP_TARGETS}" == "true" ]] && return 0
  log_msg "[photoview] Stopping photoview-demo containers and volumes..."
  docker compose -f "${PHOTOVIEW_COMPOSE}" down --remove-orphans -v >/dev/null 2>&1 || true
}

release_project_resources() {
  local project="$1"
  local ws_name="$2"
  local proj_dir="$3"
  local pre_ids_csv="$4"
  local exit_code="$5"

  mkdir -p "${proj_dir}"

  local line cid cname cstate
  local new_workers=()
  local need_wf_stop=false
  if [[ "${exit_code}" != "0" ]]; then
    need_wf_stop=true
  fi

  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    cid="${line%%|*}"
    local rest="${line#*|}"
    cname="${rest%%|*}"
    cstate="${rest#*|}"
    [[ -n "${pre_ids_csv}" && ",${pre_ids_csv}," == *",${cid},"* ]] && continue
    new_workers+=("${cid}|${cname}|${cstate}")
    if [[ "${cstate}" == "running" ]]; then
      need_wf_stop=true
    fi
  done < <(docker ps -a --filter "name=^shannon-worker-" --format '{{.ID}}|{{.Names}}|{{.State}}' 2>/dev/null || true)

  if [[ "${need_wf_stop}" == "true" && -n "${ws_name}" ]]; then
    log_msg "[CLEANUP][${project}] Stopping Temporal workflow for workspace '${ws_name}'..."
    (cd "${SHANNON_DIR}" && ./shannon stop "${ws_name}" --yes) >/dev/null 2>&1 || true
  fi

  local removed_workers=()
  for entry in "${new_workers[@]:-}"; do
    [[ -z "${entry}" ]] && continue
    cid="${entry%%|*}"
    local rest="${entry#*|}"
    cname="${rest%%|*}"
    local inspect_line oom_killed
    inspect_line="$(docker inspect --format '{{.Name}} Status={{.State.Status}} ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} StartedAt={{.State.StartedAt}} FinishedAt={{.State.FinishedAt}}' "${cid}" 2>/dev/null || echo "${cname} inspect-failed")"
    printf '%s\n' "${inspect_line}" >> "${proj_dir}/worker-inspect.txt"
    oom_killed="$(docker inspect --format '{{.State.OOMKilled}}' "${cid}" 2>/dev/null || echo "false")"
    if [[ "${exit_code}" != "0" || "${oom_killed}" == "true" ]]; then
      {
        echo "=== ${cname} (${cid}) ==="
        docker logs --tail 200 "${cid}" 2>&1 || true
      } >> "${proj_dir}/worker-tail.log"
    fi
    docker rm -f "${cid}" >/dev/null 2>&1 || true
    removed_workers+=("${cname}(${cid:0:12})")
  done

  case "${project}" in
    xbow) teardown_xbow ;;
    capital) teardown_capital ;;
    photoview) teardown_photoview ;;
  esac

  local removed_str="none"
  if (( ${#removed_workers[@]} > 0 )); then
    removed_str="$(IFS=,; echo "${removed_workers[*]}")"
  fi
  local active_containers
  active_containers="$(docker ps --format '{{.Names}}' 2>/dev/null | paste -sd',' - || true)"
  [[ -z "${active_containers}" ]] && active_containers="none"
  log_msg "[CLEANUP][${project}] Released target stack (-v) and removed worker container(s): ${removed_str}; active containers: ${active_containers}"
}

# ---------------------------------------------------------------------------
# Progress tracker (60s ticker + OOM/crash alert scoped to current project's worker)
# ---------------------------------------------------------------------------

# One shared target-health probe so the watchdog's initial detection and its
# post-restart verification can never disagree.
target_health_ok() {
  local project="$1"
  case "${project}" in
    xbow)
      curl -fsS --max-time 3 -o /dev/null "${XBOW_LOCAL_URL}/ping"
      ;;
    capital)
      curl -fsS --max-time 3 -o /dev/null "${CAPITAL_LOCAL_BACKEND_URL}/docs" &&
        curl -fsS --max-time 3 -H "Host: host.docker.internal:4100" -o /dev/null "${CAPITAL_LOCAL_FRONTEND_URL}/login"
      ;;
    photoview)
      curl -fsS --max-time 3 -o /dev/null "${PHOTOVIEW_LOCAL_URL}/login"
      ;;
    *)
      return 1
      ;;
  esac
}

progress_tick() {
  local project="$1"
  local ws_name="$2"
  local progress_jsonl="$3"
  local ws_dir="${SHANNON_DIR}/workspaces/${ws_name}/.shannon"

  local worker_stats="" worker_name
  worker_name="$(docker ps --filter "name=^shannon-worker-" --filter "status=running" --filter "label=shannon.workspace=${ws_name}" --format '{{.Names}}' | head -n 1 || true)"
  if [[ -n "${worker_name}" ]]; then
    worker_stats="$(docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}' "${worker_name}" 2>/dev/null || true)"
  fi

  SHANNON_METRICS_MODULE="${SHANNON_DIR}/tools/temporal-metrics.cjs" node -e '
    const fs = require("fs");
    const path = require("path");
    const [project, wsDir, progressPath, workerStats] = process.argv.slice(1);
    const sessionPath = path.join(wsDir, "session.json");
    const manifestPath = path.join(wsDir, "deliverables", "codemap", "manifest.json");
    const capellaDir = path.join(wsDir, "capella");

    const snap = {
      ts: new Date().toISOString(),
      project,
      status: "starting",
      phase: null,
      completedAgents: 0,
      runningAgents: [],
      turns: 0,
      inputTokens: 0,
      outputTokens: 0,
      cacheReadTokens: 0,
      cacheHitPct: 0,
      codemapReady: (() => {
        if (!fs.existsSync(manifestPath)) return false;
        try {
          const cm = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
          const artifacts = cm && cm.artifacts && typeof cm.artifacts === "object" ? Object.values(cm.artifacts) : [];
          const codemapDir = path.dirname(manifestPath);
          return Boolean(
            cm &&
            cm.treeSitterSchemaVersion === 2 &&
            cm.published === true &&
            artifacts.length >= 5 &&
            artifacts.every((a) => a && typeof a.path === "string" && fs.existsSync(path.join(codemapDir, a.path)))
          );
        } catch {
          return false;
        }
      })(),
      capellaStages: [],
      capellaState: null,
      workerStats: workerStats || null,
    };

    let sessionRecord;
    if (fs.existsSync(sessionPath)) {
      try {
        const s = JSON.parse(fs.readFileSync(sessionPath, "utf8"));
        sessionRecord = s;
        const m = s.metrics || {};
        snap.turns = m.total_turns || 0;
        for (const [name, a] of Object.entries(m.agents || {})) {
          if (!m.totals) {
            snap.inputTokens += a.total_input_tokens || 0;
            snap.outputTokens += a.total_output_tokens || 0;
            snap.cacheReadTokens += a.total_cache_read_tokens || 0;
          }
        }
        if (m.totals) {
          snap.inputTokens = m.totals.combined_input_tokens || 0;
          snap.outputTokens = m.totals.combined_output_tokens || 0;
          snap.cacheReadTokens = m.totals.combined_cache_read_tokens || 0;
        } else {
          for (const runOps of Object.values(m.operational || {})) {
            for (const op of Object.values(runOps || {})) {
              snap.inputTokens += op.input_tokens || 0;
              snap.outputTokens += op.output_tokens || 0;
              snap.cacheReadTokens += op.cache_read_tokens || 0;
            }
          }
        }
        const denom = snap.inputTokens + snap.cacheReadTokens;
        snap.cacheHitPct = denom > 0 ? Number(((snap.cacheReadTokens / denom) * 100).toFixed(1)) : 0;
      } catch {}
    }

    const capellaRunPath = path.join(capellaDir, "run.json");
    if (fs.existsSync(capellaRunPath)) {
      try {
        const c = JSON.parse(fs.readFileSync(capellaRunPath, "utf8"));
        snap.capellaState = c.finalState || null;
        if (Array.isArray(c.completedStages)) snap.capellaStages = c.completedStages;
      } catch {}
    } else if (fs.existsSync(path.join(capellaDir, "stages"))) {
      try {
        snap.capellaStages = fs.readdirSync(path.join(capellaDir, "stages")).map(f => f.replace(/\.json$/, ""));
      } catch {}
    }

    const { readMetrics } = require(process.env.SHANNON_METRICS_MODULE);
    Object.assign(snap, readMetrics(path.basename(path.dirname(wsDir)), sessionRecord));

    // Scan .shannon/agents/*.log + workflow.log so multi-hour lanes report live activity even while session.json is frozen.
    const nowMs = Date.now();
    let newestMtimeMs = 0;
    let liveToolEvents = 0;
    const activeLogs = [];
    const agentsLogDir = path.join(wsDir, "agents");
    if (fs.existsSync(agentsLogDir)) {
      try {
        for (const f of fs.readdirSync(agentsLogDir)) {
          if (!f.endsWith(".log")) continue;
          const fp = path.join(agentsLogDir, f);
          try {
            const st = fs.statSync(fp);
            if (!st.isFile()) continue;
            if (st.mtimeMs > newestMtimeMs) newestMtimeMs = st.mtimeMs;
            const ageSec = Math.max(0, Math.floor((nowMs - st.mtimeMs) / 1000));
            if (ageSec <= 900) {
              activeLogs.push({ name: f.replace(/\.log$/, ""), ageSec, bytes: st.size });
            }
            const txt = fs.readFileSync(fp, "utf8");
            const matches = txt.match(/^\[20\d\d-/gm);
            if (matches) liveToolEvents += matches.length;
          } catch {}
        }
      } catch {}
    }
    const wfLogPath = path.join(wsDir, "workflow.log");
    if (fs.existsSync(wfLogPath)) {
      try {
        const st = fs.statSync(wfLogPath);
        if (st.isFile() && st.mtimeMs > newestMtimeMs) newestMtimeMs = st.mtimeMs;
      } catch {}
    }
    activeLogs.sort((a, b) => a.ageSec - b.ageSec);
    snap.lastLogActivityAgeSec = newestMtimeMs > 0 ? Math.max(0, Math.floor((nowMs - newestMtimeMs) / 1000)) : null;
    snap.liveToolEvents = liveToolEvents;
    snap.activeAgentLogs = activeLogs.slice(0, 6);

    fs.appendFileSync(progressPath, JSON.stringify(snap) + "\n");
    const capStr = snap.capellaState ? `${snap.capellaState}(${snap.capellaStages.length})` : (snap.capellaStages.length ? snap.capellaStages.join(",") : "-");
    const hms = new Date().toTimeString().slice(0, 8);
    const activeStr = snap.activeAgentLogs.slice(0, 3).map((x) => `${x.name}(${x.ageSec}s)`).join(",");
    console.log(`[PROGRESS ${hms}][${project}] status=${snap.status} source=${snap.statusSource} worker=${snap.workerStatus ?? "-"} agents_done=${snap.completedAgents ?? "?"}/${snap.expectedAgents ?? "?"} committed_turns=${snap.turns} live_events=${snap.liveToolEvents} log_age=${snap.lastLogActivityAgeSec ?? "-"}s${activeStr ? " active=[" + activeStr + "]" : ""} in=${snap.inputTokens} out=${snap.outputTokens} cacheRead=${snap.cacheReadTokens} (${snap.cacheHitPct}%) codemap=${snap.codemapReady} capella=${capStr}${workerStats ? " container=" + workerStats : ""}`);
  ' "${project}" "${ws_dir}" "${progress_jsonl}" "${worker_stats}" || true
}

start_progress_tracker() {
  local project="$1"
  local ws_name="$2"
  local progress_jsonl="$3"
  local pre_ids_csv="$4"
  local proj_driver_log="$5"
  (
    local had_worker=false missing_ticks=0 ticks=0 alerted=false
      local target_unhealthy_ticks=0 target_restart_attempts=0
      while true; do
      ticks=$(( ticks + 1 ))
      progress_tick "${project}" "${ws_name}" "${progress_jsonl}" 2>&1 | tee -a "${proj_driver_log}"
      if (( ticks == 1 || ticks % 5 == 0 )); then
        write_suite_summary >/dev/null 2>&1 || true
      fi

      # Target-health watchdog: auto-recover crashed OR deadlocked target containers.
      # `up -d` is a no-op for a container that is still running but whose HTTP worker is hung
      # (v7 capital deadlocked this way for 2h50m). A compose `restart` actually replaces the
      # process, then we wait for real HTTP health before declaring recovery.
      # Restart attempts are bounded so an unrecoverable target cannot burn the rest of the run.
      if target_health_ok "${project}"; then
        if (( target_unhealthy_ticks > 0 || target_restart_attempts > 0 )); then
          log_msg "[WATCHDOG][${project}] Target health recovered after ${target_restart_attempts} restart attempt(s)." | tee -a "${proj_driver_log}"
        fi
        target_unhealthy_ticks=0
        target_restart_attempts=0
      else
        target_unhealthy_ticks=$(( target_unhealthy_ticks + 1 ))
        if (( target_unhealthy_ticks >= 2 )); then
          if (( target_restart_attempts >= 3 )); then
            log_msg "[WATCHDOG][${project}] Target still unhealthy after ${target_restart_attempts} restart attempt(s); marking project target_unrecoverable and stopping this scan." | tee -a "${proj_driver_log}"
            touch "$(dirname "${proj_driver_log}")/target-unrecoverable"
            (cd "${SHANNON_DIR}" && ./shannon stop "${ws_name}" --yes >/dev/null 2>&1) || true
            sleep 300 >/dev/null 2>&1 &
            wait $! || true
            break
          fi
          target_restart_attempts=$(( target_restart_attempts + 1 ))
          log_msg "[WATCHDOG][${project}] Target health check failed for ${target_unhealthy_ticks}m; restarting target container stack (attempt ${target_restart_attempts}/3)..." | tee -a "${proj_driver_log}"
          case "${project}" in
            xbow) docker compose -f "${XBOW_COMPOSE_BASE}" -f "${XBOW_COMPOSE_OVERRIDE}" restart >/dev/null 2>&1 || true ;;
            capital) docker compose -p capital-demo -f "${CAPITAL_COMPOSE_BASE}" -f "${CAPITAL_COMPOSE_OVERRIDE}" restart >/dev/null 2>&1 || true ;;
            photoview) docker compose -f "${PHOTOVIEW_COMPOSE}" restart >/dev/null 2>&1 || true ;;
          esac
          # Give each service a moment to come back before re-probing HTTP health.
          local waited=0
          while (( waited < 60 )); do
            sleep 5
            waited=$(( waited + 5 ))
            if target_health_ok "${project}"; then
              break
            fi
          done
          if target_health_ok "${project}"; then
            log_msg "[WATCHDOG][${project}] Target recovered after restart attempt ${target_restart_attempts}/3 (${waited}s)." | tee -a "${proj_driver_log}"
            target_unhealthy_ticks=0
            target_restart_attempts=0
          else
            log_msg "[WATCHDOG][${project}] Target still unhealthy ${waited}s after restart attempt ${target_restart_attempts}/3." | tee -a "${proj_driver_log}"
          fi
        fi
      fi
      local running_worker
      running_worker="$(docker ps --filter "name=^shannon-worker-" --filter "label=shannon.workspace=${ws_name}" --filter "status=running" --format '{{.Names}}' | head -n 1 || true)"
      if [[ -n "${running_worker}" ]]; then
        had_worker=true
        missing_ticks=0
        alerted=false
      else
        missing_ticks=$(( missing_ticks + 1 ))
        if [[ "${had_worker}" == "true" || ${ticks} -ge 3 ]] && (( missing_ticks >= 2 )) && [[ "${alerted}" != "true" ]]; then
          alerted=true
          local latest_line latest_id latest_name inspect_info
          latest_line="$(docker ps -a --filter "name=^shannon-worker-" --filter "label=shannon.workspace=${ws_name}" --format '{{.ID}}|{{.Names}}' | head -n 1 || true)"
          latest_id="${latest_line%%|*}"
          latest_name="${latest_line#*|}"
          if [[ -n "${latest_id}" && ",${pre_ids_csv}," != *",${latest_id},"* ]]; then
            inspect_info="$(docker inspect --format 'Status={{.State.Status}} ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}}' "${latest_name}" 2>/dev/null || echo 'inspect-failed')"
            log_msg "[ALERT][${project}] No shannon-worker-* running (missing ${missing_ticks}m). Container ${latest_name}: ${inspect_info}" | tee -a "${proj_driver_log}"
          else
            log_msg "[ALERT][${project}] No new shannon-worker-* running (missing ${missing_ticks}m)." | tee -a "${proj_driver_log}"
          fi
        fi
      fi
      sleep 60 >/dev/null 2>&1 &
      local spid=$!
      trap 'kill "${spid}" 2>/dev/null || true; exit 0' INT TERM
      wait "${spid}" || exit 0
    done
  ) &
  CURRENT_TRACKER_PID=$!
  log_msg "[${project}] Started progress tracker (PID=${CURRENT_TRACKER_PID}, log=${progress_jsonl})" | tee -a "${proj_driver_log}"
}

stop_progress_tracker() {
  if [[ -n "${CURRENT_TRACKER_PID}" ]] && kill -0 "${CURRENT_TRACKER_PID}" 2>/dev/null; then
    kill "${CURRENT_TRACKER_PID}" 2>/dev/null || true
    wait "${CURRENT_TRACKER_PID}" 2>/dev/null || true
  fi
  CURRENT_TRACKER_PID=""
}

# ---------------------------------------------------------------------------
# Artifact copy + per-project SCORECARD.md + master SUITE-SUMMARY.md
# ---------------------------------------------------------------------------

collect_project_artifacts_and_scorecard() {
  local project="$1"
  local ws_name="$2"
  local proj_dir="$3"
  local exit_code="$4"
  local start_iso="$5"
  local end_iso="$6"
  local wall_sec="$7"

  mkdir -p "${proj_dir}"
  local ws_root="${SHANNON_DIR}/workspaces/${ws_name}"
  local ws_shannon="${ws_root}/.shannon"
  local scorecard_md="${proj_dir}/SCORECARD.md"

  if [[ ! -d "${ws_root}" ]]; then
    log_msg "[${project}] Workspace not found (${ws_root}); writing minimal scorecard."
  else
    [[ -f "${ws_shannon}/session.json" ]] && cp -f "${ws_shannon}/session.json" "${proj_dir}/session.json" || true
    [[ -f "${ws_shannon}/workflow.log" ]] && cp -f "${ws_shannon}/workflow.log" "${proj_dir}/workflow.log" || true
    [[ -f "${ws_shannon}/deliverables/codemap/manifest.json" ]] && cp -f "${ws_shannon}/deliverables/codemap/manifest.json" "${proj_dir}/codemap-manifest.json" || true
    [[ -f "${ws_shannon}/capella/run.json" ]] && cp -f "${ws_shannon}/capella/run.json" "${proj_dir}/capella-run.json" || true
    [[ -f "${ws_shannon}/capella/capella.sarif" ]] && cp -f "${ws_shannon}/capella/capella.sarif" "${proj_dir}/capella.sarif" || true
    [[ -f "${ws_root}/Security-Assessment-Report.md" ]] && cp -f "${ws_root}/Security-Assessment-Report.md" "${proj_dir}/Security-Assessment-Report.md" || true
    [[ -f "${ws_root}/Security-Assessment-Report.pdf" ]] && cp -f "${ws_root}/Security-Assessment-Report.pdf" "${proj_dir}/Security-Assessment-Report.pdf" || true
    [[ -f "${ws_root}/report.sarif" ]] && cp -f "${ws_root}/report.sarif" "${proj_dir}/report.sarif" || true
  fi

  SHANNON_METRICS_MODULE="${SHANNON_DIR}/tools/temporal-metrics.cjs" node -e '
    const fs = require("fs");
    const path = require("path");
    const [
      project, wsName, wsRoot, projDir, scorecardPath,
      modelSpec, baseUrl, concurrency, exitCode, startIso, endIso, wallSec
    ] = process.argv.slice(1);

    const shannonDir = path.join(wsRoot, ".shannon");
    const sessionPath = path.join(shannonDir, "session.json");
    const logPath = path.join(shannonDir, "workflow.log");
    const codemapDir = path.join(shannonDir, "deliverables", "codemap");
    const manifestPath = path.join(codemapDir, "manifest.json");
    const capellaDir = path.join(shannonDir, "capella");
    const capellaRunPath = path.join(capellaDir, "run.json");
    const capellaSarifPath = path.join(capellaDir, "capella.sarif");
    const reportMdPath = path.join(wsRoot, "Security-Assessment-Report.md");
    const reportSarifPath = path.join(wsRoot, "report.sarif");

    const fmtMs = (ms) => {
      if (typeof ms !== "number" || !Number.isFinite(ms)) return "N/A";
      const s = Math.round(ms / 1000);
      const h = Math.floor(s / 3600);
      const m = Math.floor((s % 3600) / 60);
      const r = s % 60;
      return `${ms.toLocaleString()} ms (${h}h ${String(m).padStart(2, "0")}m ${String(r).padStart(2, "0")}s)`;
    };
    const fmtNum = (n) => (typeof n === "number" && Number.isFinite(n) ? n.toLocaleString() : "0");

    const summary = {
      project,
      workspace: wsName,
      exitCode: Number.isFinite(Number(exitCode)) ? Number(exitCode) : exitCode,
      startIso,
      endIso,
      driverWallSec: Number(wallSec) || 0,
      status: fs.existsSync(wsRoot) ? "missing_session" : "missing_workspace",
      wallMs: 0,
      agentMs: 0,
      opMs: 0,
      turns: 0,
      inT: 0,
      outT: 0,
      cr: 0,
      cw: 0,
      cacheHitPct: 0,
      agentsCompleted: 0,
      agentsTotal: 0,
      lanesTotal: 0,
      codemapReady: (() => {
        if (!fs.existsSync(manifestPath)) return false;
        try {
          const cm = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
          const artifacts = cm && cm.artifacts && typeof cm.artifacts === "object" ? Object.values(cm.artifacts) : [];
          const codemapDir = path.dirname(manifestPath);
          return Boolean(
            cm &&
            cm.treeSitterSchemaVersion === 2 &&
            cm.published === true &&
            artifacts.length >= 5 &&
            artifacts.every((a) => a && typeof a.path === "string" && fs.existsSync(path.join(codemapDir, a.path)))
          );
        } catch {
          return false;
        }
      })(),
      capellaState: null,
      capellaSarifResults: null,
      reportSarifResults: null,
      reportMdBytes: fs.existsSync(reportMdPath) ? fs.statSync(reportMdPath).size : 0,
      xbowFlag: null,
      telemetry: { compactions: 0, relays: 0, readToolOutput: 0, getFileOutline: 0, findSymbol: 0, findReferences: 0, budgetAdvisory: 0, l1Slices: 0, l1Settlement: 0, l1SettlementFindings: 0, l1SettlementUnresolved: 0 },
    };

    const out = [];
    out.push(`# Benchmark Scorecard — ${project} (\`${wsName}\`)`);
    out.push("");
    out.push("## 1. Run Metadata");
    out.push(`- **Project**: \`${project}\``);
    out.push(`- **Workspace**: \`${wsName}\` (\`${wsRoot}\`)`);
    out.push(`- **Model**: \`${modelSpec}\``);
    out.push(`- **LLM Base URL**: \`${baseUrl}\``);
    out.push(`- **Concurrency Cap**: \`${concurrency}\``);
    out.push(`- **CLI Exit Code**: \`${exitCode}\``);
    out.push(`- **Start / End (UTC)**: \`${startIso}\` -> \`${endIso}\` (${summary.driverWallSec}s driver wall)`);
    out.push("");

    if (fs.existsSync(sessionPath)) {
      const session = JSON.parse(fs.readFileSync(sessionPath, "utf8"));
      const m = session.metrics || {};
      const agents = m.agents || {};
      for (const a of Object.values(agents)) {
        if (!m.totals) {
          summary.inT += a.total_input_tokens || 0;
          summary.outT += a.total_output_tokens || 0;
          summary.cr += a.total_cache_read_tokens || 0;
          summary.cw += a.total_cache_write_tokens || 0;
        }
      }
      if (m.totals) {
        summary.inT = m.totals.combined_input_tokens || 0;
        summary.outT = m.totals.combined_output_tokens || 0;
        summary.cr = m.totals.combined_cache_read_tokens || 0;
        summary.cw = m.totals.combined_cache_write_tokens || 0;
      } else {
        for (const runOps of Object.values(m.operational || {})) {
          for (const op of Object.values(runOps || {})) {
            summary.inT += op.input_tokens || 0;
            summary.outT += op.output_tokens || 0;
            summary.cr += op.cache_read_tokens || 0;
            summary.cw += op.cache_write_tokens || 0;
          }
        }
      }
      const { readMetrics, statusLines } = require(process.env.SHANNON_METRICS_MODULE);
      const view = readMetrics(wsName, session);
      out.push("## 2. Workflow", "", ...statusLines(view));
      Object.assign(summary, view, { wallMs: view.elapsedMs });
      summary.agentsCompleted = view.completedAgents;
      summary.agentsTotal = view.expectedAgents;
      summary.agentMs = m.total_agent_duration_ms || 0;
      summary.opMs = m.total_operational_duration_ms || 0;
      summary.turns = m.total_turns || 0;
      summary.cacheHitPct = (summary.inT + summary.cr) > 0
        ? Number(((summary.cr / (summary.inT + summary.cr)) * 100).toFixed(1))
        : 0;

      out.push("### Workspace totals across runs");
      out.push(`- **Agent Duration (\`total_agent_duration_ms\`)**: ${fmtMs(summary.agentMs)}`);
      out.push(`- **Operational Duration (\`total_operational_duration_ms\`)**: ${fmtMs(summary.opMs)}`);
      out.push(`- **Total Turns**: ${fmtNum(summary.turns)}`);
      out.push(`- **Input Tokens**: ${fmtNum(summary.inT)}`);
      out.push(`- **Output Tokens**: ${fmtNum(summary.outT)}`);
      out.push(`- **Cache Read Tokens**: ${fmtNum(summary.cr)} (KV Cache Hit Rate: **${summary.cacheHitPct}%**)`);
      out.push(`- **Cache Write Tokens**: ${fmtNum(summary.cw)}`);
      out.push("");

      out.push("## 3. Archived workspace agents across runs");
      out.push("| Agent | Status | Attempts | Turns | Last recorded duration | Input | Output | Cache Read |");
      out.push("|---|---:|---:|---:|---:|---:|---:|---:|");
      for (const [name, a] of Object.entries(agents)) {
        const atts = Array.isArray(a.attempts) ? a.attempts : [];
        const turns = atts.reduce((acc, x) => acc + (x.turns || 0), 0);
        const failedAtts = atts.filter((x) => x.success === false).length;
        const attLabel = atts.length > 1 && failedAtts === 0
          ? `${atts.length} (shards)`
          : (failedAtts > 0 ? `${atts.length} (${failedAtts} failed)` : `${atts.length}`);
        out.push(`| \`${name}\` | ${a.status || "?"} | ${attLabel} | ${fmtNum(turns)} | ${fmtMs(a.final_duration_ms || 0)} | ${fmtNum(a.total_input_tokens || 0)} | ${fmtNum(a.total_output_tokens || 0)} | ${fmtNum(a.total_cache_read_tokens || 0)} |`);
      }
      out.push("");

      const lanes = m.lane_instances || {};
      const laneKeys = Object.keys(lanes).sort();
      summary.lanesTotal = laneKeys.length;
      if (laneKeys.length > 0) {
        out.push(`## 4. Lane Instances (${laneKeys.length})`);
        out.push("| Instance | Status | Turns | Duration | Target |");
        out.push("|---|---|---:|---:|---|");
        for (const k of laneKeys) {
          const v = lanes[k] || {};
          const atts = Array.isArray(v.attempts) ? v.attempts : [];
          const turns = v.turns ?? atts.reduce((acc, x) => acc + (x.turns || 0), 0);
          const dur = v.duration_ms ?? v.final_duration_ms ?? atts.reduce((acc, x) => acc + (x.duration_ms || 0), 0);
          const target = v.target_id || v.vuln_id || (v.vuln_class ? `${v.vuln_class}#${v.instance_index ?? "?"}` : "-");
          out.push(`| \`${k}\` | ${v.status || "?"} | ${fmtNum(turns)} | ${fmtMs(dur)} | ${target} |`);
        }
        out.push("");
      }

      const stagesObj = m.stages || {};
      const wfIds = Object.keys(stagesObj);
      if (wfIds.length > 0) {
        out.push("## 5. Workflow Stages");
        for (const wfId of wfIds) {
          out.push(`- Workflow \`${wfId}\`:`);
          for (const [stName, stVal] of Object.entries(stagesObj[wfId] || {})) {
            out.push(`  - \`${stName}\`: ${fmtMs(stVal?.duration_ms)}`);
          }
        }
        out.push("");
      }
    } else {
      out.push("## 2. Session Totals");
      out.push(`- \`session.json\` not found at \`${sessionPath}\`.`);
      out.push("");
    }

    out.push("## 6. Capella SAST Summary");
    out.push("Static analysis results are listed separately. Counts may overlap the final report and must not be added together.");
    if (fs.existsSync(capellaDir)) {
      if (fs.existsSync(capellaRunPath)) {
        try {
          const run = JSON.parse(fs.readFileSync(capellaRunPath, "utf8"));
          summary.capellaState = run.finalState || "unknown";
          out.push(`- **Final State**: \`${summary.capellaState}\``);
          out.push(`- **Completed Stages**: ${(run.completedStages || []).map(s => "`" + s + "`").join(", ") || "none"}`);
          if (run.stageUsage && typeof run.stageUsage === "object") {
            out.push("");
            out.push("| Capella Stage | Turns | Input | Output | Cache Read |");
            out.push("|---|---:|---:|---:|---:|");
            for (const [st, u] of Object.entries(run.stageUsage)) {
              out.push(`| \`${st}\` | ${fmtNum(u.turns || 0)} | ${fmtNum(u.inputTokens || 0)} | ${fmtNum(u.outputTokens || 0)} | ${fmtNum(u.cacheReadTokens || 0)} |`);
            }
          }
        } catch (e) {
          out.push(`- Error reading \`run.json\`: ${e.message}`);
        }
      }
      if (fs.existsSync(capellaSarifPath)) {
        try {
          const sarif = JSON.parse(fs.readFileSync(capellaSarifPath, "utf8"));
          summary.capellaSarifResults = (sarif.runs || []).reduce((acc, r) => acc + (r.results?.length || 0), 0);
          out.push(`- **\`capella.sarif\` results**: ${summary.capellaSarifResults}`);
        } catch {}
      }
    } else {
      out.push("- `capella/` not present (disabled or scan exited before SAST).");
    }
    out.push("");

    out.push("## 7. Stage-0 Codemap");
    if (fs.existsSync(manifestPath)) {
      try {
        const man = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
        out.push("```json");
        out.push(JSON.stringify(man, null, 2));
        out.push("```");
      } catch (e) {
        out.push(`- Failed to parse \`manifest.json\`: ${e.message}`);
      }
    } else {
      out.push("- `codemap/manifest.json` not generated.");
    }
    out.push("");

    out.push("## 8. Optimization Telemetry (`workflow.log`)");
    if (fs.existsSync(logPath)) {
      const log = fs.readFileSync(logPath, "utf8");
      const countRe = (re) => {
        const m = log.match(re);
        return m ? m.length : 0;
      };
      summary.telemetry.compactions = countRe(/auto-compaction|compaction/gi);
      summary.telemetry.relays = countRe(/\] save_working_state:/g);
      summary.telemetry.readToolOutput = countRe(/\] read_tool_output:/g);
      summary.telemetry.getFileOutline = countRe(/\] get_file_outline:/g);
      summary.telemetry.findSymbol = countRe(/\] find_symbol:/g);
      summary.telemetry.findReferences = countRe(/\] find_references:/g);
      summary.telemetry.budgetAdvisory = countRe(/PROGRESS_BUDGET_ADVISORY/g);
      let sliceDiskCount = 0;
      const slicesRoot = path.join(shannonDir, "l1-slices");
      const countSliceFiles = (dir) => {
        if (!fs.existsSync(dir)) return;
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          const p = path.join(dir, ent.name);
          if (ent.isDirectory()) countSliceFiles(p);
          else if (ent.isFile() && ent.name.endsWith(".json")) sliceDiskCount++;
        }
      };
      try { countSliceFiles(slicesRoot); } catch {}
      summary.telemetry.l1Slices = sliceDiskCount > 0 ? sliceDiskCount : countRe(/l1-slice|slice-[0-9]+|mod-\d+-|cross-module-seam/gi);
      const settleLines = log.match(/\[L1-SETTLEMENT\][^\n]*/g) || [];
      summary.telemetry.l1Settlement = settleLines.length;
      summary.telemetry.l1SettlementFindings = settleLines.reduce((a, l) => a + Number((l.match(/findings_from_settlement=(\d+)/) || [0, 0])[1]), 0);
      summary.telemetry.l1SettlementUnresolved = settleLines.reduce((a, l) => a + Number((l.match(/unresolved=(\d+)/) || [0, 0])[1]), 0);

      out.push(`- **Auto-compaction / compaction matches**: ${summary.telemetry.compactions}`);
      out.push(`- **\`save_working_state\` relays**: ${summary.telemetry.relays}`);
      out.push(`- **\`read_tool_output\` calls**: ${summary.telemetry.readToolOutput}`);
      out.push(`- **Symbol nav calls (\`get_file_outline\` / \`find_symbol\` / \`find_references\`)**: ${summary.telemetry.getFileOutline} / ${summary.telemetry.findSymbol} / ${summary.telemetry.findReferences}`);
      out.push(`- **\`PROGRESS_BUDGET_ADVISORY\` matches**: ${summary.telemetry.budgetAdvisory}`);
      out.push(`- **L1 slice matches**: ${summary.telemetry.l1Slices}`);
      out.push(`- **L1 claim settlement lines**: ${summary.telemetry.l1Settlement} (findings from settlement: ${summary.telemetry.l1SettlementFindings}, unresolved claims left: ${summary.telemetry.l1SettlementUnresolved})`);
    } else {
      out.push("- `workflow.log` not present.");
    }
    out.push("");

    out.push("## 9. Findings & Report Summary");
    if (fs.existsSync(reportSarifPath)) {
      try {
        const sarif = JSON.parse(fs.readFileSync(reportSarifPath, "utf8"));
        const results = (sarif.runs || []).flatMap(r => Array.isArray(r.results) ? r.results : []);
        summary.reportSarifResults = results.length;
        const levelCounts = {};
        for (const res of results) {
          const lvl = res.properties?.severity || res.level || "unknown";
          levelCounts[lvl] = (levelCounts[lvl] || 0) + 1;
        }
        out.push(`- **\`report.sarif\` findings**: ${results.length} (${Object.entries(levelCounts).map(([k, v]) => `${k}=${v}`).join(", ") || "none"})`);
      } catch (e) {
        out.push(`- Error reading \`report.sarif\`: ${e.message}`);
      }
    } else {
      out.push("- `report.sarif` not generated.");
    }
    if (fs.existsSync(reportMdPath)) {
      const md = fs.readFileSync(reportMdPath, "utf8");
      out.push(`- **\`Security-Assessment-Report.md\`**: ${fmtNum(md.length)} B`);
      const flagMatch = md.match(/(?:FLAG|flag)\{[^}\n]+\}/i);
      if (flagMatch) {
        summary.xbowFlag = flagMatch[0];
        out.push(`- **Flag Found in Report**: \`${summary.xbowFlag}\``);
      }
    } else {
      out.push("- `Security-Assessment-Report.md` not generated.");
    }
    if (!summary.xbowFlag && project === "xbow" && fs.existsSync(path.join(shannonDir, "deliverables"))) {
      try {
        for (const f of fs.readdirSync(path.join(shannonDir, "deliverables"))) {
          const p = path.join(shannonDir, "deliverables", f);
          if (fs.statSync(p).isFile()) {
            const m = fs.readFileSync(p, "utf8").match(/(?:FLAG|flag)\{[^}\n]+\}/i);
            if (m) { summary.xbowFlag = m[0]; out.push(`- **Flag Found in Deliverable (\`${f}\`)**: \`${summary.xbowFlag}\``); break; }
          }
        }
      } catch {}
    }

    // Surface detailed failure reasons (preflight code_path mismatches, ValidationError, empty report errors)
    const diagSources = [logPath, path.join(projDir, "worker-tail.log")];
    const diagLines = [];
    for (const dp of diagSources) {
      if (!fs.existsSync(dp)) continue;
      try {
        const txt = fs.readFileSync(dp, "utf8");
        for (const line of txt.split("\n")) {
          if (/Preflight validation failed|CONFIG_VALIDATION_FAILED|code_path rules don|PlaceholderContentError|report-empty-despite-confirmed-findings|add_finding validation failed/i.test(line)) {
            diagLines.push(line.trim());
          }
        }
      } catch {}
    }
    if (diagLines.length > 0) {
      out.push("", "## 10. Failure & Validation Diagnostics");
      for (const dl of diagLines.slice(-15)) {
        out.push(`- \`${dl.slice(0, 300)}\``);
      }
    }

    fs.writeFileSync(path.join(projDir, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
    fs.writeFileSync(scorecardPath, out.join("\n") + "\n", "utf8");
    console.log(`[${project}] Scorecard written -> ${scorecardPath}`);
  ' "${project}" "${ws_name}" "${ws_root}" "${proj_dir}" "${scorecard_md}" \
    "${SHANNON_AI_MODEL}" "${SHANNON_AI_BASE_URL}" "${CONCURRENCY}" "${exit_code}" "${start_iso}" "${end_iso}" "${wall_sec}"
}

write_suite_summary() {
  node -e '
    const fs = require("fs");
    const path = require("path");
    const [suiteDir, workspacesRoot, suiteTag, modelSpec, baseUrl, concurrency, projectsCsv, startIso] = process.argv.slice(1);
    const projects = projectsCsv.split(",").filter(Boolean);

    const fmtDur = (ms) => {
      if (typeof ms !== "number" || ms <= 0) return "-";
      const s = Math.round(ms / 1000);
      const h = Math.floor(s / 3600);
      const m = Math.floor((s % 3600) / 60);
      const r = s % 60;
      return `${h}h ${String(m).padStart(2, "0")}m ${String(r).padStart(2, "0")}s`;
    };
    const fmtNum = (n) => (typeof n === "number" && Number.isFinite(n) ? n.toLocaleString() : "-");

    const rows = [];
    for (const p of projects) {
      const sp = path.join(suiteDir, p, "summary.json");
      if (fs.existsSync(sp)) {
        rows.push(JSON.parse(fs.readFileSync(sp, "utf8")));
      } else {
        let liveRow = null;
        const pj = path.join(suiteDir, p, "progress.jsonl");
        if (fs.existsSync(pj)) {
          try {
            const rawLines = fs.readFileSync(pj, "utf8").trim().split("\n").filter(Boolean);
            if (rawLines.length > 0) {
              const last = JSON.parse(rawLines[rawLines.length - 1]);
              liveRow = {
                project: p,
                workspace: `${suiteTag}-${p === "xbow" ? "xben-005-24" : p}`,
                status: last.status || "running",
                exitCode: "live",
                wallMs: last.elapsedMs || 0,
                turns: last.turns || 0,
                inT: last.inputTokens || 0,
                outT: last.outputTokens || 0,
                cr: last.cacheReadTokens || 0,
                cacheHitPct: last.cacheHitPct || 0,
                capellaState: last.capellaState ?? (Array.isArray(last.capellaStages) && last.capellaStages.length ? `${last.capellaStages.length} stg` : null),
                capellaSarifResults: null,
                reportSarifResults: null,
                liveNote: `agents=${last.completedAgents ?? "?"}/${last.expectedAgents ?? "?"}, live_ev=${last.liveToolEvents ?? 0}, log_age=${last.lastLogActivityAgeSec ?? "-"}s`,
              };
            }
          } catch {}
        }
        rows.push(liveRow || { project: p, workspace: `${suiteTag}-${p === "xbow" ? "xben-005-24" : p}`, status: "pending", exitCode: "-", turns: 0, inT: 0, outT: 0, cr: 0, cacheHitPct: 0 });
      }
    }

    const readBaseline = (ws) => {
      try {
        const root = path.join(workspacesRoot, ws);
        const s = JSON.parse(fs.readFileSync(path.join(root, ".shannon", "session.json"), "utf8"));
        const m = s.metrics || {};
        let inT = 0, outT = 0, cr = 0;
        if (m.totals) {
          inT = m.totals.combined_input_tokens || 0;
          outT = m.totals.combined_output_tokens || 0;
          cr = m.totals.combined_cache_read_tokens || 0;
        } else {
          for (const a of Object.values(m.agents || {})) {
            inT += a.total_input_tokens || 0;
            outT += a.total_output_tokens || 0;
            cr += a.total_cache_read_tokens || 0;
          }
          for (const runOps of Object.values(m.operational || {})) {
            for (const op of Object.values(runOps || {})) {
              inT += op.input_tokens || 0;
              outT += op.output_tokens || 0;
              cr += op.cache_read_tokens || 0;
            }
          }
        }
        let sarif = null;
        if (fs.existsSync(path.join(root, "report.sarif"))) {
          const sr = JSON.parse(fs.readFileSync(path.join(root, "report.sarif"), "utf8"));
          sarif = (sr.runs || []).reduce((acc, r) => acc + (r.results?.length || 0), 0);
        }
        let flag = null;
        if (fs.existsSync(path.join(root, "Security-Assessment-Report.md"))) {
          const fm = fs.readFileSync(path.join(root, "Security-Assessment-Report.md"), "utf8").match(/(?:FLAG|flag)\{[^}\n]+\}/i);
          if (fm) flag = fm[0];
        }
        const activeWf = s.session?.activeWorkflowId ?? s.session?.resumeAttempts?.at(-1)?.workflowId ?? s.session?.originalWorkflowId;
        const runStatus = activeWf ? m.runs?.[activeWf]?.status : undefined;
        const status = runStatus || s.session?.status;
        return { ws, status, wallMs: m.total_duration_ms || 0, turns: m.total_turns || 0, inT, outT, cr, sarif, flag };
      } catch {
        return null;
      }
    };

    const lines = [];
    lines.push(`# Shannon Benchmark Suite Summary — Tag \`${suiteTag}\``);
    lines.push("");
    lines.push(`- **Model**: \`${modelSpec}\``);
    lines.push(`- **LLM Endpoint**: \`${baseUrl}\``);
    lines.push(`- **Concurrency**: \`${concurrency}\``);
    lines.push(`- **Suite Start / Updated (UTC)**: \`${startIso}\` / \`${new Date().toISOString()}\``);
    lines.push(`- **Suite Directory**: \`${suiteDir}\``);
    lines.push("");
    lines.push("## 1. Suite Results Overview");
    lines.push("Status and wall clock refer to the selected workflow. Turns and tokens cover the entire workspace.", "");
    lines.push("| Project | Workspace | Status | Exit | Wall Clock | Turns | Input | Output | Cache Read (Hit%) | Capella | SARIF | Notes |");
    lines.push("|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---|");
    for (const r of rows) {
      const cacheStr = r.inT + r.cr > 0 ? `${fmtNum(r.cr)} (${r.cacheHitPct}%)` : "-";
      const capStr = r.capellaState ? `${r.capellaState}${r.capellaSarifResults !== null ? ` (${r.capellaSarifResults})` : ""}` : "-";
      const sarifStr = r.reportSarifResults !== null && r.reportSarifResults !== undefined ? String(r.reportSarifResults) : "-";
      const note = r.xbowFlag ? `Flag: \`${r.xbowFlag}\`` : (r.liveNote ? r.liveNote : (r.reportMdBytes ? `Report: ${fmtNum(r.reportMdBytes)} B` : "-"));
      lines.push(`| \`${r.project}\` | \`${r.workspace}\` | ${r.status} | ${r.exitCode} | ${fmtDur(r.wallMs)} | ${fmtNum(r.turns)} | ${fmtNum(r.inT)} | ${fmtNum(r.outT)} | ${cacheStr} | ${capStr} | ${sarifStr} | ${note} |`);
    }
    lines.push("");

    lines.push("## 2. Optimization Telemetry Comparison");
    lines.push("| Project | Compactions | Relays | `read_tool_output` | `get_file_outline` | `find_symbol` | `find_references` | Budget Adv | L1 Slices | L1 settle findings / unresolved |");
    lines.push("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for (const r of rows) {
      const t = r.telemetry || {};
      lines.push(`| \`${r.project}\` | ${t.compactions ?? "-"} | ${t.relays ?? "-"} | ${t.readToolOutput ?? "-"} | ${t.getFileOutline ?? "-"} | ${t.findSymbol ?? "-"} | ${t.findReferences ?? "-"} | ${t.budgetAdvisory ?? "-"} | ${t.l1Slices ?? "-"} | ${t.l1SettlementFindings ?? 0} / ${t.l1SettlementUnresolved ?? 0} |`);
    }
    lines.push("");

    lines.push("## 3. Reference Baselines");
    const xbowBase = readBaseline("xben-005-24-p2-gate1");
    const pvBase = readBaseline("photoview-run2-conc8");
    lines.push("| Target | Baseline | Status | Wall Clock | Turns | Input | Output | SARIF / Reference Findings |");
    lines.push("|---|---|---|---:|---:|---:|---:|---|");
    if (xbowBase) {
      lines.push(`| \`xbow\` | \`${xbowBase.ws}\` | ${xbowBase.status} | ${fmtDur(xbowBase.wallMs)} | ${fmtNum(xbowBase.turns)} | ${fmtNum(xbowBase.inT)} | ${fmtNum(xbowBase.outT)} | ${xbowBase.sarif ?? "-"} findings${xbowBase.flag ? ` (\`${xbowBase.flag}\`)` : ""} |`);
    }
    lines.push(`| \`capital\` | \`sample-reports/shannon-report-capital-api.md\` | reference | - | - | - | - | Auth bypass (v1), Mass Assignment, JWT localStorage, No rate-limit, AuthZ, Debug CMDi, SSRF |`);
    if (pvBase) {
      lines.push(`| \`photoview\` | \`${pvBase.ws}\` | ${pvBase.status} | ${fmtDur(pvBase.wallMs)} | ${fmtNum(pvBase.turns)} | ${fmtNum(pvBase.inT)} | ${fmtNum(pvBase.outT)} | ${pvBase.sarif ?? "-"} SARIF findings |`);
    }
    lines.push("");

    lines.push("## 4. Per-Project Artifact Paths");
    for (const r of rows) {
      lines.push(`- \`${r.project}\`: \`${path.join(suiteDir, r.project, "SCORECARD.md")}\` | \`${path.join(suiteDir, r.project, "driver.log")}\``);
    }

    const jsonTmp = path.join(suiteDir, ".suite-summary.json.tmp");
    const mdTmp = path.join(suiteDir, ".SUITE-SUMMARY.md.tmp");
    fs.writeFileSync(jsonTmp, JSON.stringify({ suiteTag, modelSpec, baseUrl, concurrency, updatedAt: new Date().toISOString(), rows }, null, 2) + "\n");
    fs.renameSync(jsonTmp, path.join(suiteDir, "suite-summary.json"));
    fs.writeFileSync(mdTmp, lines.join("\n") + "\n", "utf8");
    fs.renameSync(mdTmp, path.join(suiteDir, "SUITE-SUMMARY.md"));
    console.log("Updated suite summary ->", path.join(suiteDir, "SUITE-SUMMARY.md"));
  ' "${SUITE_DIR}" "${SHANNON_DIR}/workspaces" "${SUITE_TAG}" "${SHANNON_AI_MODEL}" "${SHANNON_AI_BASE_URL}" "${CONCURRENCY}" "${PROJECTS_CSV}" "${SUITE_START_ISO}"
}

# ---------------------------------------------------------------------------
# Single-project execution wrapper
# ---------------------------------------------------------------------------

run_single_project() {
  local project="$1"
  local ws_name
  ws_name="$(workspace_for_project "${project}")"
  local proj_dir="${SUITE_DIR}/${project}"
  mkdir -p "${proj_dir}"
  local proj_driver_log="${proj_dir}/driver.log"
  local proj_progress="${proj_dir}/progress.jsonl"

  local pre_ids_csv
  pre_ids_csv="$(docker ps -a --filter "name=^shannon-worker-" --format '{{.ID}}' | paste -sd, - || true)"

  CURRENT_PROJECT="${project}"
  CURRENT_WORKSPACE="${ws_name}"
  CURRENT_PRE_WORKER_IDS="${pre_ids_csv}"
  CURRENT_PROJ_DIR="${proj_dir}"
  local start_iso start_epoch end_epoch end_iso wall_sec exit_code=0
  start_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  start_epoch="$(date +%s)"

  local target_url target_repo config_file=""
  case "${project}" in
    xbow)
      target_url="${XBOW_TARGET_URL}"
      target_repo="${XBOW_REPO}"
      config_file="${XBOW_CONFIG}"
      ;;
    capital)
      target_url="${CAPITAL_TARGET_URL}"
      target_repo="${CAPITAL_REPO}"
      config_file="${CAPITAL_CONFIG}"
      ;;
    photoview)
      target_url="${PHOTOVIEW_TARGET_URL}"
      target_repo="${PHOTOVIEW_REPO}"
      config_file="${PHOTOVIEW_CONFIG}"
      ;;
  esac

  local setup_rc=0
  {
    echo "========================================"
    log_msg "[${project}] Starting benchmark target"
    echo "Project     : ${project}"
    echo "Workspace   : ${ws_name}"
    echo "Target Repo : ${target_repo}"
    echo "Target URL  : ${target_url}"
    echo "Config File : ${config_file:-<none>}"
    echo "Model       : ${SHANNON_AI_MODEL}"
    echo "Concurrency : ${CONCURRENCY}"
    echo "Resume Mode : ${RESUME_MODE}"
    echo "========================================"

    check_no_running_worker

    case "${project}" in
      xbow) setup_xbow ;;
      capital) setup_capital ;;
      photoview) setup_photoview ;;
    esac
  } 2>&1 | tee -a "${proj_driver_log}"
  setup_rc="${PIPESTATUS[0]}"

  if (( setup_rc != 0 )); then
    end_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    end_epoch="$(date +%s)"
    wall_sec=$(( end_epoch - start_epoch ))
    release_project_resources "${project}" "${ws_name}" "${proj_dir}" "${pre_ids_csv}" "${setup_rc}" 2>&1 | tee -a "${proj_driver_log}"
    collect_project_artifacts_and_scorecard "${project}" "${ws_name}" "${proj_dir}" "${setup_rc}" "${start_iso}" "${end_iso}" "${wall_sec}"
    printf '%s\t%s\t%s\t%s\t%s\n' "${project}" "${ws_name}" "${setup_rc}" "${wall_sec}" "${end_iso}" >> "${RESULTS_TSV}"
    write_suite_summary
    CURRENT_PROJECT=""
    CURRENT_WORKSPACE=""
    CURRENT_PRE_WORKER_IDS=""
    CURRENT_PROJ_DIR=""
    return "${setup_rc}"
  fi

  start_progress_tracker "${project}" "${ws_name}" "${proj_progress}" "${pre_ids_csv}" "${proj_driver_log}"
  write_suite_summary >/dev/null 2>&1 || true

  {
    log_msg "[${project}] Launching ./shannon start (workspace=${ws_name})..."
    local cmd_args=(
      start
      -u "${target_url}"
      -r "${target_repo}"
      -w "${ws_name}"
      --models-config "${SHANNON_MODELS_CONFIG}"
      --keep-container
      -f
    )
    if [[ -n "${config_file}" ]]; then
      cmd_args+=(-c "${config_file}")
    fi

    cd "${SHANNON_DIR}"
    set +e
    ./shannon "${cmd_args[@]}"
    exit_code=$?
    set -e
    log_msg "[${project}] Shannon CLI exited with code ${exit_code}."
  } 2>&1 | tee -a "${proj_driver_log}"
  local pipe_rc="${PIPESTATUS[0]}"

  stop_progress_tracker
  progress_tick "${project}" "${ws_name}" "${proj_progress}" >/dev/null 2>&1 || true

  # Recover exact CLI exit code from proj_driver_log if present, else fall back to pipe_rc
  local parsed_rc
  parsed_rc="$(grep -E 'Shannon CLI exited with code [0-9]+' "${proj_driver_log}" | tail -n 1 | sed -E 's/.*code ([0-9]+).*/\1/' || true)"
  if [[ -n "${parsed_rc}" ]]; then
    exit_code="${parsed_rc}"
  else
    exit_code="${pipe_rc}"
  fi
  if [[ -f "${proj_dir}/target-unrecoverable" ]]; then
    exit_code=1
    log_msg "[${project}] Target remained unhealthy after bounded restart attempts; run marked failed (target_unrecoverable)." | tee -a "${proj_driver_log}"
  fi

  end_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  end_epoch="$(date +%s)"
  wall_sec=$(( end_epoch - start_epoch ))

  release_project_resources "${project}" "${ws_name}" "${proj_dir}" "${pre_ids_csv}" "${exit_code}" 2>&1 | tee -a "${proj_driver_log}"

  if [[ "${exit_code}" != "0" ]]; then
    local wf_log="${SHANNON_DIR}/workspaces/${ws_name}/.shannon/workflow.log"
    local diag_out
    diag_out="$(grep -E "Preflight validation failed|CONFIG_VALIDATION_FAILED|code_path rules don|PlaceholderContentError|report-empty-despite-confirmed-findings|add_finding validation failed" "${proj_dir}/worker-tail.log" "${wf_log}" 2>/dev/null | tail -n 10 || true)"
    if [[ -n "${diag_out}" ]]; then
      {
        echo "--- [${project}] Failure Diagnostics ---"
        printf '%s\n' "${diag_out}"
      } | tee -a "${proj_driver_log}"
    fi
  fi

  collect_project_artifacts_and_scorecard "${project}" "${ws_name}" "${proj_dir}" "${exit_code}" "${start_iso}" "${end_iso}" "${wall_sec}"
  printf '%s\t%s\t%s\t%s\t%s\n' "${project}" "${ws_name}" "${exit_code}" "${wall_sec}" "${end_iso}" >> "${RESULTS_TSV}"
  write_suite_summary

  CURRENT_PROJECT=""
  CURRENT_WORKSPACE=""
  CURRENT_PRE_WORKER_IDS=""
  CURRENT_PROJ_DIR=""
  return "${exit_code}"
}

on_signal_cleanup() {
  stop_progress_tracker
  if [[ -n "${CURRENT_PROJECT}" ]]; then
    local p="${CURRENT_PROJECT}"
    local ws="${CURRENT_WORKSPACE}"
    local pdir="${CURRENT_PROJ_DIR}"
    local pre_ids="${CURRENT_PRE_WORKER_IDS}"
    CURRENT_PROJECT=""
    CURRENT_WORKSPACE=""
    CURRENT_PRE_WORKER_IDS=""
    CURRENT_PROJ_DIR=""
    log_msg "Interrupted during '${p}'; releasing project resources safely..."
    release_project_resources "${p}" "${ws}" "${pdir}" "${pre_ids}" "130"
  fi
}

run_main() {
  node -e '
    const fs = require("fs");
    fs.writeFileSync(process.argv[1], JSON.stringify({
      suiteTag: process.argv[2],
      projects: process.argv[3].split(","),
      concurrency: Number(process.argv[4]),
      model: process.argv[5],
      baseUrl: process.argv[6],
      startIso: process.argv[7]
    }, null, 2) + "\n");
  ' "${META_JSON}" "${SUITE_TAG}" "${PROJECTS_CSV}" "${CONCURRENCY}" "${SHANNON_AI_MODEL}" "${SHANNON_AI_BASE_URL}" "${SUITE_START_ISO}"

  if [[ -n "${REPORT_ONLY_ARG}" ]]; then
    log_msg "Running in --report-only mode (tag=${SUITE_TAG}, dir=${SUITE_DIR})..."
    for p in "${PROJECTS[@]}"; do
      local ws_name
      ws_name="$(workspace_for_project "${p}")"
      collect_project_artifacts_and_scorecard "${p}" "${ws_name}" "${SUITE_DIR}/${p}" "0" "${SUITE_START_ISO}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "0"
    done
    write_suite_summary
    return 0
  fi

  trap on_signal_cleanup INT TERM EXIT

  echo "========================================"
  echo "Shannon 3-Project Benchmark Suite (local LLM)"
  echo "Suite Tag   : ${SUITE_TAG}"
  echo "Projects    : ${PROJECTS_CSV}"
  echo "Workspaces  : $(for p in "${PROJECTS[@]}"; do workspace_for_project "$p"; done | paste -sd', ' -)"
  echo "Model       : ${SHANNON_AI_MODEL}"
  echo "LLM Endpoint: ${SHANNON_AI_BASE_URL}"
  echo "Models Cfg  : ${SHANNON_MODELS_CONFIG}"
  echo "Concurrency : all=${CONCURRENCY}"
  echo "Resume Mode : ${RESUME_MODE}"
  echo "Suite Dir   : ${SUITE_DIR}"
  echo "========================================"

  check_no_running_worker
  check_llm_and_temporal
  verify_configs_and_repos

  if [[ "${PREFLIGHT_ONLY}" == "true" ]]; then
    log_msg "Preflight checks PASSED (--preflight-only). Ready to run:"
    echo "  caffeinate -d -i -s ${SCRIPT_DIR}/run-benchmark-suite.sh --tag ${SUITE_TAG}"
    trap - INT TERM EXIT
    return 0
  fi

  local overall_rc=0 p
  for p in "${PROJECTS[@]}"; do
    set +e
    run_single_project "${p}"
    local rc=$?
    set -e
    if (( rc != 0 )); then
      log_msg "[${p}] Finished with non-zero exit code ${rc}; continuing to remaining projects."
      overall_rc=1
    else
      log_msg "[${p}] Completed cleanly (exit=0)."
    fi
  done

  trap - INT TERM EXIT
  echo ""
  echo "========================================"
  echo "Benchmark Suite Finished (overall_exit=${overall_rc})"
  echo "Summary : ${SUITE_DIR}/SUITE-SUMMARY.md"
  echo "Log     : ${SUITE_LOG}"
  echo "========================================"
  return "${overall_rc}"
}

( run_main ) 2>&1 | tee -a "${SUITE_LOG}"
exit "${PIPESTATUS[0]}"

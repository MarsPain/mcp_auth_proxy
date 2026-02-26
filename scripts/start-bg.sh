#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

RUN_DIR="${PROJECT_ROOT}/.run"
PID_FILE="${RUN_DIR}/mcp-auth-proxy.pid"
LOG_FILE="${RUN_DIR}/mcp-auth-proxy.log"
ENTRY_FILE="${PROJECT_ROOT}/index.mjs"
NODE_BIN="${NODE_BIN:-node}"

is_pid_alive() {
  local pid="$1"
  local out
  if out="$(kill -0 "${pid}" 2>&1)"; then
    return 0
  fi
  if [[ "${out}" == *"Operation not permitted"* ]]; then
    return 0
  fi
  return 1
}

mkdir -p "${RUN_DIR}"

if [[ -f "${PID_FILE}" ]]; then
  existing_pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
  if [[ -n "${existing_pid}" ]] && is_pid_alive "${existing_pid}"; then
    echo "mcp-auth-proxy is already running (pid=${existing_pid})."
    echo "Status: npm run status:bg"
    exit 0
  fi
  rm -f "${PID_FILE}"
fi

if [[ -z "${UPSTREAM_MCP_URL:-}" ]]; then
  echo "UPSTREAM_MCP_URL is not set."
  echo "Example:"
  echo "  export UPSTREAM_MCP_URL=\"https://mcp.craft.do/links/<id>/mcp\""
  exit 1
fi

touch "${LOG_FILE}"

(
  cd "${PROJECT_ROOT}"
  nohup "${NODE_BIN}" "${ENTRY_FILE}" >>"${LOG_FILE}" 2>&1 &
  echo $! >"${PID_FILE}"
)

sleep 1
new_pid="$(cat "${PID_FILE}")"
if is_pid_alive "${new_pid}"; then
  echo "mcp-auth-proxy started in background (pid=${new_pid})."
  echo "Log file: ${LOG_FILE}"
  echo "Stop: npm run stop:bg"
  exit 0
fi

echo "Start command issued (pid=${new_pid}), but process liveness could not be verified immediately."
echo "Check status: npm run status:bg"
echo "Recent logs:"
tail -n 40 "${LOG_FILE}" || true
exit 0

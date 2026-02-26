#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

RUN_DIR="${PROJECT_ROOT}/.run"
PID_FILE="${RUN_DIR}/mcp-auth-proxy.pid"
LOG_FILE="${RUN_DIR}/mcp-auth-proxy.log"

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

if [[ ! -f "${PID_FILE}" ]]; then
  echo "mcp-auth-proxy status: stopped"
  echo "Start: npm run start:bg"
  exit 0
fi

pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
if [[ -z "${pid}" ]]; then
  echo "mcp-auth-proxy status: stopped (invalid pid file)"
  exit 0
fi

if is_pid_alive "${pid}"; then
  echo "mcp-auth-proxy status: running (pid=${pid})"
  echo "Log file: ${LOG_FILE}"
  exit 0
fi

echo "mcp-auth-proxy status: stopped (stale pid=${pid})"
exit 0

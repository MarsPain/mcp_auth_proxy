#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

RUN_DIR="${PROJECT_ROOT}/.run"
PID_FILE="${RUN_DIR}/mcp-auth-proxy.pid"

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
  echo "mcp-auth-proxy is not running (pid file not found)."
  exit 0
fi

pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
if [[ -z "${pid}" ]]; then
  echo "Invalid pid file. Cleaning up."
  rm -f "${PID_FILE}"
  exit 0
fi

if ! is_pid_alive "${pid}"; then
  echo "mcp-auth-proxy is not running (stale pid=${pid})."
  rm -f "${PID_FILE}"
  exit 0
fi

if ! kill "${pid}" 2>/dev/null; then
  echo "Failed to stop pid=${pid} (permission denied)."
  exit 1
fi

for _ in {1..20}; do
  if ! is_pid_alive "${pid}"; then
    rm -f "${PID_FILE}"
    echo "mcp-auth-proxy stopped."
    exit 0
  fi
  sleep 0.25
done

echo "Graceful stop timed out, force killing pid=${pid}."
kill -9 "${pid}" 2>/dev/null || true
rm -f "${PID_FILE}"
echo "mcp-auth-proxy force stopped."

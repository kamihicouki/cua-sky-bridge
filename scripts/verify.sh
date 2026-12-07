#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "==> Running Swift unit & integration tests..."
swift test --package-path "${REPO_DIR}"

echo "==> Building release binary..."
swift build --package-path "${REPO_DIR}" -c release

echo "==> Running doctor check..."
"${REPO_DIR}/.build/release/cua-sky-bridge" doctor --json

echo "==> All checks passed."

#!/bin/bash
# Quick build script for the standalone TSTBench OpenCode image
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT"

echo "Building tstbench-opencode image..."
docker build -t tstbench-opencode -f docker/Dockerfile docker/

echo "Done! Run sandboxes with:"
echo "  python scripts/run_sandbox_container.py run --agent opencode --sandboxes-root datasets/skill_inject --results-dir runs/smoke"

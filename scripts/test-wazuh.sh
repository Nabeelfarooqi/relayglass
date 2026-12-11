#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
node soc/replay.mjs --verify

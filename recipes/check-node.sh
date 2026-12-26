#!/usr/bin/env bash
# Runs every Node.js recipe. Needs Node.js 24.7 or newer.
set -euo pipefail
cd "$(dirname "$0")/node"
for recipe in *.mjs; do node "$recipe"; done

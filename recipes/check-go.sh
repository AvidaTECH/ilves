#!/usr/bin/env bash
# Runs every Go recipe. Needs Go 1.27 or newer. Nothing is downloaded.
set -euo pipefail
cd "$(dirname "$0")/go"
export GOTOOLCHAIN=local GOPROXY=off
for recipe in *.go; do go vet "$recipe"; go run "$recipe"; done

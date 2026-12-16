#!/usr/bin/env bash
# Compile the whole production graph in one solc invocation. The IR optimizer
# can emit different code for a subset of sources or a test compilation.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/contracts/out-pvt11"
forge build --root contracts --force --ast --skip test script --out "$out" --cache-path "$PWD/contracts/cache-pvt11"
node scripts/recourse/executor-runtime-template.mjs "$out" --check

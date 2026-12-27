#!/usr/bin/env bash
# D-121 edge-case suite: commit-SHA-seeded Foundry fuzz/invariants + Halmos symbolic checks.
# Author: Sirius (@siriusthemaster)
set -euo pipefail
export PATH="$HOME/.foundry/bin:$HOME/.local/bin:$PATH"

if git rev-parse --verify HEAD >/dev/null 2>&1; then
  SEED="0x$(git rev-parse HEAD | cut -c1-16)"
else
  SEED="0x8141844181418441"
fi
echo "fuzz seed (commit SHA prefix): $SEED"

forge test --fuzz-seed "$SEED" -vv

# Halmos cannot execute Foundry's preprocessed `new` (deployCode helper), so disable dynamic test linking.
# Assertion timeout 0 = no solver timeout, otherwise the ETH-conservation check reports a timeout.
export FOUNDRY_DYNAMIC_TEST_LINKING=false
forge build --force --ast --extra-output storageLayout metadata >/dev/null
halmos --contract EdgeCasesHalmos --solver-timeout-assertion 0

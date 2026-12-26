#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.foundry/bin:$PATH"

if git rev-parse --verify HEAD >/dev/null 2>&1; then
  SEED="0x$(git rev-parse HEAD | cut -c1-16)"
else
  SEED="0x8141844181418441"
fi

echo "Running commit-SHA-seeded Foundry fuzz & invariant suite with seed: $SEED"
forge test --fuzz-seed "$SEED" -vv

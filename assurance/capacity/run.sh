#!/usr/bin/env bash
# Install the pinned Linux proof tools in a temporary directory, run the
# benchmark with the given arguments and remove everything on exit.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export RUNNER_TEMP="$scratch" GITHUB_PATH="$scratch/path" TMPDIR="$scratch/tmp"
mkdir -p "$TMPDIR" "$scratch/npm"
bash scripts/ci-tools.sh proof
cp proof/package.json proof/package-lock.json "$scratch/npm/"
npm ci --ignore-scripts --silent --prefix "$scratch/npm"
export PATH="$scratch/npm/node_modules/.bin:$(paste -sd: "$GITHUB_PATH"):$PATH"
python3 -Bu assurance/capacity/bench.py "$@"

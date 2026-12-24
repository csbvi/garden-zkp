#!/usr/bin/env bash
# Runs the whole life of a vault with real proofs on a network of its own.
#     bash operator/daily/story.sh BUILT [copy]
# BUILT holds what build.py makes. Whatever is missing there is built first.
# With `copy` the network starts as a copy of Starknet Sepolia. Nothing is sent there.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
built=${1:?}
python3 -Bu "$here/build.py" "$built"
folder=${RUNNER_TEMP:-$built}/story
rm -rf "$folder"
cargo +1.96.0 build --release --locked --manifest-path "$here/Cargo.toml"
programs=${CARGO_TARGET_DIR:-$here/target}/release
"$programs/daily" "${2:-network}" "$folder" "$built" "$here/../../circuits/small.json" 5077
trap '"$programs/daily" stop "$folder"' EXIT
"$programs/story" "$folder"
"$programs/daily" check "$folder/deployment.json"

#!/usr/bin/env bash
# Runs the whole life of a vault with real proofs on a local network.
#     bash operator/daily/story.sh BUILT
# BUILT holds what build.py makes. Whatever is missing there is built first.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
built=${1:?}
python3 -Bu "$here/build.py" "$built"
folder=${RUNNER_TEMP:-$built}/story
rm -rf "$folder"
cargo +1.96.0 run --release --locked --manifest-path "$here/Cargo.toml" --bin story -- "$folder" "$built"

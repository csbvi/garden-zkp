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
curl --fail --silent --show-error --location --retry 3 \
    https://github.com/iden3/circom/releases/download/v2.2.3/circom-linux-amd64 -o "$scratch/bin/circom"
echo "85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3  $scratch/bin/circom" | sha256sum --check -
chmod +x "$scratch/bin/circom"
if [[ " $* " == *" library "* ]]; then
    # joint.rs is built inside the prover's own source, so its lock file pins
    # every dependency.
    git init --quiet "$scratch/prover"
    git -C "$scratch/prover" fetch --quiet --depth 1 https://github.com/TaceoLabs/co-snarks \
        97adcc06afc0d506c2d6aa9f81b2e342fd8108c0
    git -C "$scratch/prover" checkout --quiet FETCH_HEAD
    cp assurance/capacity/joint.rs "$scratch/prover/co-circom/co-circom/src/bin/joint.rs"
    rustup toolchain install 1.90.0 --profile minimal --no-self-update
    (cd "$scratch/prover" && cargo +1.90.0 build --release --locked -p co-circom --bin joint --features mpc-net/tls)
    mv "$scratch/prover/target/release/joint" "$scratch/bin/joint"
    rm -rf -- "$scratch/prover"
fi
cp proof/package.json proof/package-lock.json "$scratch/npm/"
npm ci --ignore-scripts --silent --prefix "$scratch/npm"
export PATH="$scratch/npm/node_modules/.bin:$(paste -sd: "$GITHUB_PATH"):$PATH"
python3 -Bu assurance/capacity/bench.py "$@"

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
# `CAPACITY_BIN` keeps the two built programs between jobs of one run.
if [[ -n "${CAPACITY_BIN:-}" && -x "$CAPACITY_BIN/check" ]]; then
    cp "$CAPACITY_BIN/joint" "$CAPACITY_BIN/check" "$scratch/bin/"
elif [[ " $* " =~ " library "|^" check "|^" rounds " ]]; then
    # Both are built inside the prover's own source, so its lock file pins
    # every dependency. The VM gains one module, which only counts.
    git init --quiet "$scratch/prover"
    git -C "$scratch/prover" fetch --quiet --depth 1 https://github.com/TaceoLabs/co-snarks \
        97adcc06afc0d506c2d6aa9f81b2e342fd8108c0
    git -C "$scratch/prover" checkout --quiet FETCH_HEAD
    cp assurance/capacity/{joint,check}.rs "$scratch/prover/co-circom/co-circom/src/bin/"
    mkdir "$scratch/prover/co-circom/circom-mpc-vm/src/mpc_vm"
    cp assurance/capacity/depth.rs "$scratch/prover/co-circom/circom-mpc-vm/src/mpc_vm/"
    echo 'pub mod depth;' >> "$scratch/prover/co-circom/circom-mpc-vm/src/mpc_vm.rs"
    rustup toolchain install 1.90.0 --profile minimal --no-self-update
    (cd "$scratch/prover" && cargo +1.90.0 build --release --locked -p co-circom --bin joint --bin check --features mpc-net/tls)
    mv "$scratch"/prover/target/release/{joint,check} "$scratch/bin/"
    if [[ -n "${CAPACITY_BIN:-}" ]]; then
        mkdir -p "$CAPACITY_BIN"
        cp "$scratch"/bin/{joint,check} "$CAPACITY_BIN/"
    fi
    rm -rf -- "$scratch/prover"
fi
cp proof/package.json proof/package-lock.json "$scratch/npm/"
npm ci --ignore-scripts --silent --prefix "$scratch/npm"
export PATH="$scratch/npm/node_modules/.bin:$(paste -sd: "$GITHUB_PATH"):$PATH"
python3 -Bu assurance/capacity/bench.py "$@"

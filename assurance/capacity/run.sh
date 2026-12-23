#!/usr/bin/env bash
# Install the pinned Linux proof tools in a temporary directory, run the
# benchmark with the given arguments and remove everything on exit.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export TMPDIR="$scratch/tmp"
mkdir "$TMPDIR" "$scratch/bin" "$scratch/npm"
download() {
    curl --fail --silent --show-error --location --retry 3 "https://github.com/$1" -o "$scratch/$2"
    echo "$3  $scratch/$2" | sha256sum --check -
}
download iden3/circom/releases/download/v2.2.3/circom-linux-amd64 bin/circom \
    85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3
chmod +x "$scratch/bin/circom"
download TaceoLabs/co-snarks/releases/download/co-circom-v0.10.0/co-circom-x86_64-unknown-linux-gnu.tar.gz co-circom.tar.gz \
    9faa61f45d5bf94d64d4221a5614df6b60bcca89c85c9a961955211bfbd3c4e1
tar -xzf "$scratch/co-circom.tar.gz" -C "$scratch/bin"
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
cp circuits/package.json circuits/package-lock.json "$scratch/npm/"
npm ci --ignore-scripts --silent --prefix "$scratch/npm"
export PATH="$scratch/npm/node_modules/.bin:$scratch/bin:$PATH"
python3 -Bu assurance/capacity/bench.py "$@"

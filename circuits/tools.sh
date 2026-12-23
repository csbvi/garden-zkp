#!/usr/bin/env bash
# Installs the pinned native compiler and prover into $RUNNER_TEMP/bin.
set -euo pipefail
cd "${RUNNER_TEMP:?}"
mkdir -p bin
fetch() {
    curl --fail --silent --show-error --location --retry 3 "https://github.com/$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check -
}
fetch iden3/circom/releases/download/v2.2.3/circom-linux-amd64 bin/circom \
    85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3
fetch iden3/rapidsnark/releases/download/v0.1.0/rapidsnark-linux-x86_64-v0.1.0.zip rapidsnark.zip \
    b0a57c58a0d6ec39f2d5f1930411a56ca21d2d49030ce0216c70e14a5a33f392
unzip -p rapidsnark.zip '*/bin/prover' > bin/rapidsnark
chmod +x bin/circom bin/rapidsnark
echo "$PWD/bin" >> "$GITHUB_PATH"
echo "CIRCOM=$PWD/bin/circom" >> "$GITHUB_ENV"

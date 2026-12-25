#!/usr/bin/env bash
# Installs the pinned native compiler and prover into $RUNNER_TEMP/bin. A Mac gets
# only the prover, which is enough to run what was built elsewhere.
set -euo pipefail
cd "${RUNNER_TEMP:?}"
mkdir -p bin
fetch() {
    curl --fail --silent --show-error --location --retry 3 "https://github.com/$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | shasum -a 256 --check -
}
case "$(uname -sm)" in
    "Linux x86_64") target=linux-x86_64
        digest=b0a57c58a0d6ec39f2d5f1930411a56ca21d2d49030ce0216c70e14a5a33f392
        fetch iden3/circom/releases/download/v2.2.3/circom-linux-amd64 bin/circom \
            85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3
        chmod +x bin/circom
        echo "CIRCOM=$PWD/bin/circom" >> "${GITHUB_ENV:-/dev/null}" ;;
    "Darwin arm64") target=macOS-arm64
        digest=796bb2a6dfb62319ebb3fb48459d5c246c1cb1981ebd31a9ffce662c0f962aa0 ;;
    *) echo "no pinned release for this computer" >&2; exit 1 ;;
esac
fetch "iden3/rapidsnark/releases/download/v0.1.0/rapidsnark-$target-v0.1.0.zip" rapidsnark.zip "$digest"
unzip -p rapidsnark.zip '*/bin/prover' > bin/rapidsnark
chmod +x bin/rapidsnark
echo "$PWD/bin" >> "${GITHUB_PATH:-/dev/null}"

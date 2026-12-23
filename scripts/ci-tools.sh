#!/usr/bin/env bash
# The pinned Cairo tools. The compiler version fixes every class hash.
set -euo pipefail
cd "${RUNNER_TEMP:?}"
verified_download() {
    local project=$1 tag=$2 name=$3 digest=$4
    curl --fail --silent --show-error --location --retry 3 \
        "https://github.com/$project/releases/download/$tag/$name" -o "$name"
    printf '%s  %s\n' "$digest" "$name" | sha256sum --check -
}

install_release() {
    verified_download "$@"
    tar -xzf "$3" --strip-components=1
}
install_release software-mansion/scarb v2.22.0 scarb-v2.22.0-x86_64-unknown-linux-gnu.tar.gz \
    f843978ef990c7a5cdee52a7914846d002c303fc910a0deaf6f99fba07cdc9c9
install_release foundry-rs/starknet-foundry v0.65.0 starknet-foundry-v0.65.0-x86_64-unknown-linux-gnu.tar.gz \
    fcc34cdaa18d3c8898d6413463bac9b8df012200052eea1ec62600dcf930d994
install_release software-mansion/universal-sierra-compiler v2.12.0 universal-sierra-compiler-v2.12.0-x86_64-unknown-linux-gnu.tar.gz \
    14a105dccd3abc1c542ba428cd3fd19824cc375b62fc3f213be925be7d21c042
echo "$PWD/bin" >> "$GITHUB_PATH"

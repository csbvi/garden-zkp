#!/usr/bin/env bash
# The generated verifier uses a separate Cairo toolchain.
set -euo pipefail
cd "${RUNNER_TEMP:?}"
mkdir -p bin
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
case "${1:-}" in
  cairo)
    install_release software-mansion/scarb v2.18.0 scarb-v2.18.0-x86_64-unknown-linux-gnu.tar.gz \
        8e80c4017fed8047569247431fb52238f4c87e34808dfb4f475ed14bf0e9ad39
    install_release foundry-rs/starknet-foundry v0.59.0 starknet-foundry-v0.59.0-x86_64-unknown-linux-gnu.tar.gz \
        cd0377defe199e397686e0803334d30138067988d594a079c20f8a3c621abbd4
    install_release software-mansion/universal-sierra-compiler v2.11.0 universal-sierra-compiler-v2.11.0-x86_64-unknown-linux-gnu.tar.gz \
        6a3a0bd3819bf92536c627c74122b211a48fe11432350d75a235572c61e111a2
    ;;
  proof)
    install_release software-mansion/scarb v2.22.0 scarb-v2.22.0-x86_64-unknown-linux-gnu.tar.gz \
        f843978ef990c7a5cdee52a7914846d002c303fc910a0deaf6f99fba07cdc9c9
    install_release foundry-rs/starknet-foundry v0.65.0 starknet-foundry-v0.65.0-x86_64-unknown-linux-gnu.tar.gz \
        fcc34cdaa18d3c8898d6413463bac9b8df012200052eea1ec62600dcf930d994
    install_release software-mansion/universal-sierra-compiler v2.12.0 universal-sierra-compiler-v2.12.0-x86_64-unknown-linux-gnu.tar.gz \
        14a105dccd3abc1c542ba428cd3fd19824cc375b62fc3f213be925be7d21c042
    verified_download TaceoLabs/co-snarks co-circom-v0.10.0 co-circom-x86_64-unknown-linux-gnu.tar.gz \
        9faa61f45d5bf94d64d4221a5614df6b60bcca89c85c9a961955211bfbd3c4e1
    tar -xzf co-circom-x86_64-unknown-linux-gnu.tar.gz -C bin
    ;;
  *) exit 2 ;;
esac
echo "$PWD/bin" >> "$GITHUB_PATH"

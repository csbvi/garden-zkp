#!/usr/bin/env bash
# Installs the pinned local Starknet network into FOLDER. On GitHub it also adds FOLDER to the PATH.
#     bash operator/daily/tools.sh FOLDER
set -euo pipefail
mkdir -p "${1:?}"
cd "$1"
case "$(uname -sm)" in
    "Linux x86_64") target=x86_64-unknown-linux-gnu
        digest=4d48daa0b48054d74ed48e69f4983d36f9df11ce9e3735158c35d3ffed8d99fd ;;
    "Darwin arm64") target=aarch64-apple-darwin
        digest=997414804ea5d480ca73074f5b2217ac200200b14be4cb8fb88c4d3bd95ad640 ;;
    *) echo "no pinned release for this computer" >&2; exit 1 ;;
esac
curl --fail --silent --show-error --location --retry 3 --output devnet.tar.gz \
    "https://github.com/starknet-io/starknet-devnet/releases/download/v0.12.0/starknet-devnet-$target.tar.gz"
printf '%s  devnet.tar.gz\n' "$digest" | shasum -a 256 --check -
tar -xzf devnet.tar.gz starknet-devnet
rm devnet.tar.gz
echo "$PWD" >> "${GITHUB_PATH:-/dev/null}"

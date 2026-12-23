#!/usr/bin/env bash
# Usage: run.sh [simulation] [encoding] [full]. The default is the first two, without the
# collaborative proof. Everything lives in one temporary directory, removed on exit.
# The exit status is non-zero when any part fails.
set -uo pipefail
R=$(mktemp -d); trap 'rm -rf -- "$R"' EXIT
export RUNNER_TEMP=$R GITHUB_PATH=$R/path TMPDIR=$R/tmp SCARB_CACHE=$R/scarb-cache SCARB_CONFIG=$R/scarb-config \
  npm_config_cache=$R/npm PIP_CACHE_DIR=$R/pip XDG_CACHE_HOME=$R/xdg XDG_DATA_HOME=$R/data NO_COLOR=1
mkdir -p "$TMPDIR"
mkdir "$R/repo"; tar --exclude=./target --exclude=./.git -cf - . | tar -xf - -C "$R/repo"
cd "$R/repo"
bash scripts/ci-tools.sh proof >"$R/tools.log" 2>&1 || { tail -20 "$R/tools.log"; exit 1; }
export PATH="$R/bin:$PATH"
echo "node $(node --version) uv $(command -v uv) py $(command -v python3.13)"
{ python3.13 -m venv "$R/env" || uv venv --seed --python 3.13 "$R/env"; } >"$R/v.log" 2>&1 || { tail "$R/v.log"; exit 1; }
export PATH="$R/env/bin:$PATH"
python -m pip install -q 'garaga==2.0.0' 'cryptography==51.0.1' 'starknet-py==0.30.0' 'poseidon-py==0.2.0' >"$R/p.log" 2>&1 || { tail "$R/p.log"; exit 1; }
npm ci --ignore-scripts --prefix proof >"$R/n.log" 2>&1 || { tail "$R/n.log"; exit 1; }
export PATH="$R/repo/proof/node_modules/.bin:$PATH" PYTHONPATH="$R/repo:$R/repo/zz_job"
scarb --version; snforge --version
curl -sfL https://raw.githubusercontent.com/starkware-libs/sequencer/1e9fb7a3c3aca31105a997a0f41e9928db913bc8/crates/apollo_compile_to_casm/resources/allowed_libfuncs.json -o "$R/libfuncs.json" || echo no-libfunc-list
python -Bu zz_job/job.py "$@"; status=$?; echo "job exit $status"; exit "$status"

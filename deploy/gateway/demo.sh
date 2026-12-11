#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
cache="${XDG_CACHE_HOME:-$HOME/.cache}/vanian-gateway"
mkdir -p "$cache"
gateway="${AGENTGATEWAY:-$cache/agentgateway-1.8.1}"
if [[ ! -x "$gateway" ]]; then
  [[ -z "${AGENTGATEWAY:-}" && "$(uname -sm)" == 'Linux x86_64' ]] || { echo "Set AGENTGATEWAY to the v1.8.1 binary for this host" >&2; exit 1; }
  tmp=$(mktemp "$cache/download.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  curl -fLsS https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-linux-amd64 -o "$tmp"
  echo "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191  $tmp" | sha256sum -c -
  chmod 755 "$tmp"
  mv "$tmp" "$gateway"
fi
"$gateway" --version | python3 -c 'import json,sys; assert json.load(sys.stdin)["git_revision"] == "b22a72a024a29699b559ea8df2deb32c7bcb4ccf"'
python=python3
cryptography_version=50.0.0
python_requirements=("cryptography==$cryptography_version")
if [[ " $* " == *" --check-reader "* || " $* " == *" --console-test "* ]]; then
  python_requirements+=('pysqlite3==0.6.2')
fi
ready_python() {
  "$1" -c '
import sys
import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
if cryptography.__version__ != sys.argv[1] or not hasattr(Ed25519PublicKey, "public_bytes_raw"):
    sys.exit(1)
' "$cryptography_version" 2>/dev/null || return 1
  if (( ${#python_requirements[@]} > 1 )); then
    "$1" -c 'import runpy; runpy.run_path("deploy/gateway/reader/reader.py")' 2>/dev/null || return 1
  fi
}
if ! ready_python "$python"; then
  python="$cache/python/bin/python"
  if [[ ! -x "$python" ]]; then python3 -m venv "$cache/python"; fi
  if ! ready_python "$python"; then "$python" -m pip install -q "${python_requirements[@]}"; fi
  ready_python "$python"
fi
cargo build --locked -p aip-moat --bin aip-moat -p aip-mcp-gateway --bin aip-execution-assurance -p aip-gateway-dp --bin aip-gateway-dp --bin aip-gateway-crl --bin aip-gateway-pin --bin aip-gateway-policy --bin aip-gateway-export --example check_boundary
target_dir=$(cargo metadata --locked --no-deps --format-version=1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')
if [[ " $* " == *" --benchmark "* ]]; then
  cargo build --locked --release -p aip-gateway-dp --bin aip-gateway-dp
fi
scanner_setup=$(deploy/gateway/scanner/prepare.sh)
export VANIAN_SCANNER_PYTHON="${scanner_setup%%$'\n'*}"
export VANIAN_SCANNER_SOURCE="${scanner_setup#*$'\n'}"
if [[ "${VANIAN_NATIVE:-0}" == 1 ]]; then
  exec sudo env VANIAN_SCANNER_SOURCE="$VANIAN_SCANNER_SOURCE" VANIAN_SCANNER_PYTHON="$VANIAN_SCANNER_PYTHON" "$(command -v "$python")" deploy/gateway/demo/run.py --bin-dir "$target_dir/debug" --agentgateway "$gateway" "$@"
fi
exec "$python" deploy/gateway/demo/run.py --bin-dir "$target_dir/debug" --agentgateway "$gateway" "$@"

#!/usr/bin/env bash
set -euo pipefail
cache=${XDG_CACHE_HOME:-$HOME/.cache}/vanian-gateway
revision=d755830b5c1d707ab8cec01322f0f42819278a34
src=${VANIAN_SCANNER_SOURCE:-$cache/scanner-$revision}
venv=${VANIAN_SCANNER_VENV:-$cache/scanner-venv-$revision}
mkdir -p "$cache"
if [[ ! -e "$src/.git" ]]; then
  git init -q "$src"
  git -C "$src" fetch --depth 1 https://github.com/cisco-ai-defense/mcp-scanner.git "$revision"
  git -C "$src" checkout -q --detach FETCH_HEAD
fi
test "$(git -C "$src" rev-parse HEAD)" = "$revision"
git -C "$src" diff --quiet HEAD --
if ! command -v uv >/dev/null; then
  python3 -m venv "$cache/install-uv"
  "$cache/install-uv/bin/python" -m pip install --quiet uv==0.13.13 >&2
  export PATH="$cache/install-uv/bin:$PATH"
fi
UV_PROJECT_ENVIRONMENT="$venv" uv sync --project "$src" --frozen --no-dev >&2
printf '%s\n' "$venv/bin/python" "$src"

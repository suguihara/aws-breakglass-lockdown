#!/usr/bin/env bash
# Regenerates the .drawio files and the PNG exports for the three languages.
#
# Needs Python 3 and Google Chrome (or Chromium). Set CHROME to the browser
# binary if it is not in the default macOS location. PNGs are rendered by the
# diagrams.net viewer script loaded from viewer.diagrams.net.
#
# If you edit a .drawio file by hand in draw.io, export the PNGs from draw.io
# instead (File > Export as > PNG, one page at a time), or the next run of this
# script will overwrite your changes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
PROFILE="$(mktemp -d)"
trap 'rm -rf "$PROFILE"' EXIT

render() {
  local lang="$1"; shift
  local names=("$@")
  local build="$ROOT/build/$lang"
  local sizes
  sizes="$(python3 "$ROOT/tools/gen_drawio.py" --lang "$lang" \
    --out "$ROOT/diagrams/$lang/breakglass-lockdown-aws.drawio" --html "$build")"
  mkdir -p "$ROOT/diagrams/$lang/png"
  for i in 1 2 3; do
    local size
    size="$(python3 -c 'import json,sys; w,h=json.loads(sys.argv[1])[sys.argv[2]]; print(f"{w},{h}")' "$sizes" "$i")"
    "$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=2 \
      --window-size="$size" --virtual-time-budget=20000 --user-data-dir="$PROFILE" \
      --screenshot="$ROOT/diagrams/$lang/png/${names[$((i-1))]}.png" "file://$build/page$i.html" 2>/dev/null
  done
}

render en    01-architecture 02-tiered-flow 03-rollback-flow
render pt-BR 01-arquitetura  02-fluxo-niveis 03-fluxo-reversao
render es    01-arquitectura 02-flujo-por-niveles 03-flujo-de-reversion
echo "done: $(ls "$ROOT"/diagrams/*/png/*.png | wc -l | tr -d ' ') PNGs"

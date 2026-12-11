#!/usr/bin/env bash
# Build a self-contained, double-clickable viewer page for a Binaric app.
#
#   tools/viewer/view.sh app.bnr              -> app.view.html (next to app.bnr)
#   tools/viewer/view.sh app.graph.json       -> app.view.html
#   tools/viewer/view.sh edit.session.json    -> edit.view.html
#   tools/viewer/view.sh app.bnr out.html     -> out.html
#
# The output is a single HTML file with the graph JSON inlined: no server,
# works offline, can be shared like a PDF.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin="${BINARIC:-$here/../bin/binaric}"
in="${1:?usage: view.sh <app.bnr | app.graph.json | edit.session.json> [out.html]}"
[[ -f "$in" ]] || { echo "view.sh: no such file: $in" >&2; exit 1; }

base="$(basename "$in")"
case "$base" in
  *.bnr)          name="${base%.bnr}";          kind=bundle ;;
  *.session.json) name="${base%.session.json}"; kind=session ;;
  *.graph.json)   name="${base%.graph.json}";   kind=graph ;;
  *.json)         name="${base%.json}";         kind=graph ;;
  *) echo "view.sh: expected .bnr, .graph.json or .session.json" >&2; exit 1 ;;
esac
out="${2:-$(dirname "$in")/$name.view.html}"

tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
case "$kind" in
  bundle)  [[ -x "$bin" ]] || { echo "view.sh: binaric not found at $bin (set BINARIC=...)" >&2; exit 1; }
           "$bin" bundle inspect "$in" --graph-json > "$tmp" ;;
  session) [[ -x "$bin" ]] || { echo "view.sh: binaric not found at $bin (set BINARIC=...)" >&2; exit 1; }
           "$bin" session show "$in" --graph-json > "$tmp" ;;
  graph)   cp "$in" "$tmp" ;;
esac

# Inline the JSON. "</" is escaped so string data can never close the <script> tag.
python3 -I - "$here/index.html" "$tmp" "$name" "$out" <<'PY'
import json, sys
template, data_path, name, out = sys.argv[1:5]
doc = json.load(open(data_path, encoding="utf-8"))
payload = json.dumps({"name": name, "doc": doc}, ensure_ascii=False).replace("</", "<\\/")
html = open(template, encoding="utf-8").read()
marker = "/*BINARIC_DATA*/"
assert html.count(marker) == 2, "template marker missing"  # one in the tag, one in the boot check
i = html.index(marker)                                      # the first one is inside the data tag
html = html[:i] + payload + html[i + len(marker):]
open(out, "w", encoding="utf-8").write(html)
PY
echo "wrote $out"

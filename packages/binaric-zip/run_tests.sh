#!/usr/bin/env bash
# Import, check, test and run every case in fixtures/cases.tsv on the BIRC VM and interpreter.
# Usage: ./run_tests.sh            (BINARIC=/path/to/binaric, ENGINES="birc interp")
# Works in a temporary copy, so the package directory is left untouched.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=${BINARIC:-$here/../../target/release/binaric}
bin=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")
engines=${ENGINES:-birc interp}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/binaric.json" "$here/src" "$here/tests" "$here/fixtures" "$work/"
cd "$work"

"$bin" project import-dir src --store .binaric >/dev/null
"$bin" project import-dir tests --store .binaric >/dev/null
"$bin" project check binaric.json >/dev/null
"$bin" project test binaric.json >/dev/null
"$bin" project build --all --path binaric.json >/dev/null
echo "project check, test (interp+BIRC) and build: ok"

hex() { od -An -v -tx1 "$1" | tr -d ' \n'; }

pass=0
fail=0
while IFS=$'\t' read -r id _mode root args expected; do
  argv=()
  for a in $args; do
    case $a in
      @*) argv+=("0x$(hex "fixtures/${a#@}.zip")") ;;
      %*) argv+=("0x$(hex "fixtures/${a#%}.head.bin")") ;;
      *) argv+=("$a") ;;
    esac
  done
  for engine in $engines; do
    if ! out=$("$bin" run build/binaric-zip-tests.bnr --root "$root" --engine "$engine" \
      --fuel unlimited "${argv[@]}" 2>err.txt); then
      out="error: $(tail -n1 err.txt)"
    fi
    if [[ $expected == sha256:* && $out == '#x"'*'"' ]]; then
      h=${out#'#x"'}
      h=${h%'"'}
      # decode hex to bytes, then hash
      out="sha256:$(printf '%b' "$(printf '%s' "$h" | sed 's/../\\x&/g')" | sha256sum | cut -d' ' -f1)"
    fi
    if [[ $out == "$expected" ]]; then
      pass=$((pass + 1))
    else
      fail=$((fail + 1))
      echo "FAIL $engine $id: expected $expected, got ${out:0:200}"
    fi
  done
done <fixtures/cases.tsv

echo "cases: $pass passed, $fail failed (engines: $engines)"
[[ $fail -eq 0 ]]

#!/usr/bin/env bash
# Signs the FNK0104's demo updates (BOTA) from the committed BIRC images. The secret keys are
# not in the repository: pass the folder that holds them (default ~/.config/binaric/keys), made
# with `binaric bundle keygen`. The board trusts devices/keys/fnk0104-{mldsa87,ed25519}.pub.
#
#   firmware/esp32s3/apps/sign_updates.sh [keys-dir]
set -euo pipefail
cd "$(dirname "$0")"
KEYS=${1:-$HOME/.config/binaric/keys}
B=../../../target/release/binaric
sign() { "$B" ota sign "$1.birc" --key "$KEYS/$2.bkey.json" --target fnk0104 --seq "$3" -o "$4" > /dev/null; }
sign canvas_tick_v2 fnk0104-mldsa87 1 canvas_v2.bota
sign canvas_tick_v2 fnk0104-ed25519 2 canvas_v2_ed.bota
# Signed properly, by a key the board does not trust.
sign canvas_tick_v2 stranger 3 canvas_v2_stranger.bota
ls -l ./*.bota

#!/bin/sh
set -eu

# binaric-runtime container entrypoint.
#
# Usage (default): serve the configured bundle over HTTP.
#   docker run --rm -p 8080:8080 <image>
#
# Environment variables:
#   BINARIC_BUNDLE        path to a .bnr bundle (default: bundled cloud_api.bnr)
#   BINARIC_ROOT          root name for serve (default: api_handler)
#   BINARIC_HOST          bind host (default: 0.0.0.0)
#   BINARIC_PORT          bind port (default: 8080)
#   BINARIC_ENGINE        birc | interp (default: birc)
#   BINARIC_SECRETS       comma-separated KEY=VALUE grants, e.g. "API_KEY=abc"
#   BINARIC_ALLOW         effect allow-list (csv: io,kv,secret,clock,http,...)
#   BINARIC_DENY          effect deny-list (csv, default from runtime: pure)
#   BINARIC_MAX_REQUESTS  exit after serving N requests (optional)
#
# Full passthrough: if the first argument is a binaric-runtime subcommand,
# exec it directly. Examples:
#   docker run --rm <image> version
#   docker run --rm <image> run /srv/binaric/samples/hello_world.bnr 5
#   docker run --rm -v "$PWD/app.bnr:/app.bnr:ro" <image> serve /app.bnr --root api_handler

if [ "$#" -gt 0 ]; then
  case "$1" in
    run|serve|version|help|--help|-h|--version|-V)
      exec binaric-runtime "$@"
      ;;
  esac
fi

BUNDLE="${BINARIC_BUNDLE:-/srv/binaric/samples/cloud_api.bnr}"
HOST="${BINARIC_HOST:-0.0.0.0}"
PORT="${BINARIC_PORT:-8080}"
ENGINE="${BINARIC_ENGINE:-birc}"
ROOT="${BINARIC_ROOT:-api_handler}"

set -- serve "$BUNDLE" --host "$HOST" --port "$PORT" --engine "$ENGINE" --root "$ROOT"

if [ -n "${BINARIC_SECRETS:-}" ]; then
  old_IFS=$IFS
  IFS=','
  for pair in $BINARIC_SECRETS; do
    case "$pair" in
      *=*) set -- "$@" --secret "$pair" ;;
    esac
  done
  IFS=$old_IFS
fi

if [ -n "${BINARIC_ALLOW:-}" ]; then
  set -- "$@" --allow "$BINARIC_ALLOW"
fi
if [ -n "${BINARIC_DENY:-}" ]; then
  set -- "$@" --deny "$BINARIC_DENY"
fi
if [ -n "${BINARIC_MAX_REQUESTS:-}" ]; then
  set -- "$@" --max-requests "$BINARIC_MAX_REQUESTS"
fi

exec binaric-runtime "$@"

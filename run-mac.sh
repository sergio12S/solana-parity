#!/bin/bash
# run-mac.sh [CASE ...] : the same comparison with the macOS builds, inside a sandbox without network.
cd "$(dirname "$0")" && ROOT=$PWD && WORK=$(mktemp -d /private/tmp/parity.XXXXXX) && mkdir -p out && trap 'rm -rf "$WORK"' EXIT
ulimit -n 1000000 2>/dev/null || ulimit -n 65536
cd "$WORK" && sandbox-exec -D WORK="$WORK" -D OWNER="$HOME" -f "$ROOT/sandbox.sb" env -i PATH=/usr/bin:/bin HOME="$WORK" TMPDIR="$WORK" AGAVE="$ROOT/mac/agave/bin/solana-test-validator" SURFPOOL="$ROOT/mac/surf/surfpool" SURFPOOL_ARGS="$SURFPOOL_ARGS" PYTHONDONTWRITEBYTECODE=1 "$ROOT/mac/venv/bin/python" -u "$ROOT/${PROGRAM:-parity.py}" --json "$WORK/last.json" "$@"
r=$?; [ -f "$WORK/last.json" ] && cp "$WORK/last.json" "$ROOT/out/last.json"; exit $r

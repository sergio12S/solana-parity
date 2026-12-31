#!/bin/bash
# run.sh [CASE ...] : builds the image once and runs the comparison in a closed container. Linux x86_64.
set -e
cd "$(dirname "$0")"
IMAGE=${IMAGE:-solana-parity:1}
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" .
mkdir -p out && chmod 777 out
# io_uring is what the validator needs and Docker forbids. Nothing else is opened.
exec docker run --rm --init --network none --cap-drop ALL --security-opt no-new-privileges --security-opt "seccomp=$PWD/seccomp.json" --ulimit memlock=-1 --ulimit nofile=1000000:1000000 -e SURFPOOL_ARGS -v "$PWD:/p:ro" -v "$PWD/out:/out" "$IMAGE" python3 -u "/p/${PROGRAM:-parity.py}" --json /out/last.json "$@"

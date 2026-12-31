#!/bin/bash
# watch.sh [VERSION] : compares a Surfpool release, the newest one by default, with the Agave version it reports.
# Needs gh for the checksums that GitHub keeps of every release file. Writes out/report.md.
set -euo pipefail
cd "$(dirname "$0")" && mkdir -p out && chmod 777 out
sum() { gh api "repos/$1/releases/tags/v$2" --jq ".assets[] | select(.name == \"$3\") | .digest" | sed 's/^sha256://'; }
V=${1:-$(gh api repos/solana-foundation/surfpool/releases/latest --jq .tag_name)}; V=${V#v}
[[ $V =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "strange version: $V"; exit 1; }
S=$(sum solana-foundation/surfpool "$V" surfpool-linux-x64.tar.gz); [[ $S =~ ^[0-9a-f]{64}$ ]] || { echo 'no checksum for Surfpool'; exit 1; }
export IMAGE="solana-parity:watch-$V"
docker build -q -t "$IMAGE" --build-arg "SURFPOOL_VERSION=$V" --build-arg "SURFPOOL_SHA=$S" . >/dev/null
# Surfpool says which Solana it stands for. The reference has to be the same version.
A=$(./run.sh transfer_ok | sed -n 's/^agave \([0-9.]*\) .* with solana \([0-9.]*\)$/\1 \2/p'); read -r HAVE WANT <<< "$A"
if [ "$HAVE" != "$WANT" ]; then
  X=$(sum anza-xyz/agave "$WANT" solana-release-x86_64-unknown-linux-gnu.tar.bz2); [[ $X =~ ^[0-9a-f]{64}$ ]] || { echo "no checksum for Agave $WANT"; exit 1; }
  docker build -q -t "$IMAGE" --build-arg "SURFPOOL_VERSION=$V" --build-arg "SURFPOOL_SHA=$S" --build-arg "AGAVE_VERSION=$WANT" --build-arg "AGAVE_SHA=$X" . >/dev/null
fi
./run.sh > out/cases.txt || true
./fuzz.sh "${SEED:-1}" --count "${COUNT:-1000}" > out/fuzz.txt || true
{
  echo "Surfpool $V against Agave $WANT."; echo
  echo '### Cases'; echo '```'; grep -E '^[0-9]+ cases|^Not seen any more' out/cases.txt || tail -5 out/cases.txt; echo '```'
  echo '### New differences'; echo '```'; awk '/^(NEW|BROKE)/{p=1} /^(same|known|timing|[0-9]+ cases)/{p=0} p' out/cases.txt | cut -c1-300 | head -150; echo '```'
  echo "### Random transactions, seed ${SEED:-1}"; echo '```'; sed -n '/^Of /,$p' out/fuzz.txt | cut -c1-300 | head -150; echo '```'
  echo 'Written by a program. A new difference is not yet a fault: it can be on purpose, or a mistake in the case.'
} > out/report.md
cat out/report.md

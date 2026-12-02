#!/usr/bin/env bash
# Build the plugin, start the test stack and run the end-to-end tests.
#   ./run.sh          run tests, keep the stack running (admin UI: http://localhost:28000)
#   ./run.sh --down   run tests, then stop the stack
#   ./run.sh --clean  remove the stack and all generated state
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: do not rewrite /work paths
cd "$(dirname "$0")"

if [ "${1:-}" = "--clean" ]; then
  docker compose down -v --remove-orphans
  rm -rf runtime
  exit 0
fi

(cd ../mtlsgw && GOOS=linux GOARCH=amd64 sh ./build.sh)

mkdir -p runtime/plugin/mtlsgw
# keep the plugin's data/ folder between runs, replace the binary
cp ../mtlsgw/dist/mtlsgw/mtlsgw ../mtlsgw/dist/mtlsgw/icon.png runtime/plugin/mtlsgw/
chmod +x runtime/plugin/mtlsgw/mtlsgw || true

docker compose up -d --force-recreate
# give the tester container time to install its tools
for _ in $(seq 1 60); do
  docker compose exec -T tester sh -c 'command -v jq >/dev/null && command -v curl >/dev/null' 2>/dev/null && break
  sleep 1
done

rc=0
docker compose exec -T tester bash /work/e2e.sh || rc=$?

if [ "${1:-}" = "--down" ]; then
  docker compose down
else
  echo "stack still running: admin UI http://localhost:28000  (./run.sh --clean to remove)"
fi
exit $rc

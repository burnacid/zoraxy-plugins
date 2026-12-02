#!/usr/bin/env sh
# Build the mtlsgw plugin into dist/mtlsgw/ (ready to copy into Zoraxy's plugin folder).
#   ./build.sh                 -> linux/amd64 (Docker image)
#   GOARCH=arm64 ./build.sh    -> linux/arm64 (Raspberry Pi etc.)
#   GOOS=windows ./build.sh    -> mtlsgw.exe
set -eu
cd "$(dirname "$0")"

GOOS="${GOOS:-linux}"
GOARCH="${GOARCH:-amd64}"
OUT="dist/mtlsgw"
BIN="mtlsgw"
[ "$GOOS" = "windows" ] && BIN="mtlsgw.exe"

# unit tests run for the host platform, not the build target
env -u GOOS -u GOARCH go test ./internal/...
mkdir -p "$OUT"
CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -ldflags "-s -w" -o "$OUT/$BIN" .
cp icon.png "$OUT/icon.png"
echo "built $OUT/$BIN ($GOOS/$GOARCH)"

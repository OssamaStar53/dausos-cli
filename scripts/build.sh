#!/usr/bin/env bash
# dausos-cli: Builds dist/dausos-cli-<version>-<os>-<arch>
# with cgo for the runner's OS; on macOS TARGET_GOARCH may name the other CPU.
# Usage: scripts/build.sh [version]   (the release passes the tag)
set -euo pipefail

version="${1:-dev}"
goos="$(go env GOHOSTOS)"
host_arch="$(go env GOHOSTARCH)"
goarch="${TARGET_GOARCH:-$host_arch}"

if [ -n "${TARGET_GOOS:-}" ] && [ "$TARGET_GOOS" != "$goos" ]; then
  echo "target OS is $TARGET_GOOS, but this runner is $goos" >&2
  exit 1
fi

if [ "$goarch" != "$host_arch" ] && [ "$goos" != darwin ]; then
  echo "target CPU is $goarch, but this runner is $host_arch: cgo needs a native runner" >&2
  exit 1
fi

ext=""
if [ "$goos" = windows ]; then
  ext=".exe"
fi

mkdir -p dist
out="dist/dausos-cli-${version}-${goos}-${goarch}${ext}"
CGO_ENABLED=1 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "-s -w" -o "$out" .
echo "built $out"

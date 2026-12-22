#!/usr/bin/env bash
# Build CMSHunter binaries for Linux and Windows.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
BIN="cmshunter"

echo "==> Cleaning dist/"
rm -rf "$DIST"
mkdir -p "$DIST"

echo "==> Building Linux AMD64 ($DIST/$BIN)"
GOOS=linux GOARCH=amd64 go build -o "$DIST/$BIN" ./cmd/cmshunter/

echo "==> Building Windows AMD64 ($DIST/${BIN}.exe)"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$DIST/${BIN}.exe" ./cmd/cmshunter/

echo "==> Done. Binaries:"
ls -lh "$DIST/"

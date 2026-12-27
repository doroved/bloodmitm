#!/bin/sh
# Build, ad-hoc sign, archive, hash, and optionally Ed25519-sign a BloodMITM macOS release.
# Usage: ./scripts/release.sh v0.2.0 [path/to/ed25519_priv.pem]
set -eu

VER="${1:-v0.1.0}"
KEY="${2:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
ARCHIVE="BloodMITM-${VER}-macos-arm64.tar.gz"

export PATH="$HOME/.blood/bin:$PATH"
cd "$ROOT"

echo "==> Building release binary..."
blood build --release -o BloodMITM

echo "==> Packaging BloodMITM.app..."
mkdir -p BloodMITM.app/Contents/MacOS BloodMITM.app/Contents/Resources
cp BloodMITM BloodMITM.app/Contents/MacOS/BloodMITM
cp assets/AppIcon.icns BloodMITM.app/Contents/Resources/AppIcon.icns
codesign --force --deep --sign - BloodMITM.app
codesign -v --strict BloodMITM.app

mkdir -p "$DIST"
tar -czf "$DIST/$ARCHIVE" BloodMITM.app
(cd "$DIST" && shasum -a 256 "$ARCHIVE" > SHA256SUMS.txt)

if [ -n "$KEY" ] && [ -f "$KEY" ]; then
    echo "==> Signing with Ed25519 ($KEY)..."
    openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$DIST/$ARCHIVE" -out "$DIST/$ARCHIVE.sig"
fi

echo "==> Done! Upload files from $DIST/ to GitHub Release $VER:"
ls -lh "$DIST"

#!/bin/sh
# BloodMITM installer for macOS (Apple Silicon) and Linux (x86_64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/doroved/bloodmitm/main/scripts/install.sh | sh
set -eu

REPO="doroved/bloodmitm"
OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Darwin-arm64)
    ASSET="BloodMITM-macos-arm64.tar.gz"
    PLATFORM="macos"
    ;;
  Linux-x86_64)
    ASSET="BloodMITM-linux-x86_64.tar.gz"
    PLATFORM="linux"
    ;;
  *)
    echo "Unsupported platform: ${OS} ${ARCH} (supported: macOS arm64, Linux x86_64)" >&2
    exit 1
    ;;
esac

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

BASE_URL="https://github.com/${REPO}/releases/latest/download"
echo "Downloading ${ASSET} from ${REPO}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP}/${ASSET}"

if curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED="$(grep "  ${ASSET}\$" "${TMP}/SHA256SUMS.txt" | awk '{print $1}' || true)"
  if [ -n "$EXPECTED" ]; then
    if command -v shasum >/dev/null 2>&1; then
      ACTUAL="$(shasum -a 256 "${TMP}/${ASSET}" | awk '{print $1}')"
    else
      ACTUAL="$(sha256sum "${TMP}/${ASSET}" | awk '{print $1}')"
    fi
    if [ "$ACTUAL" != "$EXPECTED" ]; then
      echo "SHA-256 mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
      exit 1
    fi
    echo "SHA-256 verified."
  fi
fi

tar -xzf "${TMP}/${ASSET}" -C "$TMP"

if [ "$PLATFORM" = "macos" ]; then
  DEST="/Applications/BloodMITM.app"
  rm -rf "$DEST"
  mv "${TMP}/BloodMITM.app" "$DEST"
  # Ensure no quarantine attribute is present
  xattr -dr com.apple.quarantine "$DEST" 2>/dev/null || true
  echo "Installed BloodMITM to ${DEST}"
  echo "Run: open ${DEST}"
else
  BIN_DIR="${HOME}/.local/bin"
  mkdir -p "$BIN_DIR"
  install -m 755 "${TMP}/BloodMITM" "${BIN_DIR}/BloodMITM"
  echo "Installed BloodMITM to ${BIN_DIR}/BloodMITM"
  case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) echo "Add to PATH: export PATH=\"${BIN_DIR}:\$PATH\"" ;;
  esac
fi

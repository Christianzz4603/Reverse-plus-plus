#!/data/data/com.termux/files/usr/bin/sh
# Installs the latest reversepp build into Termux:
#   curl -fL https://github.com/Christianzz4603/Reverse-plus-plus/releases/download/reversepp-latest/install-termux.sh | sh
set -e
BASE="https://github.com/Christianzz4603/Reverse-plus-plus/releases/download/reversepp-latest"
# Compact build (arm64, arm, x86, Dalvik) by default; "full" has all 39 processor families:
#   curl -fL .../install-termux.sh | sh -s full
ASSET="reversepp-aarch64-linux-android"
if [ "${1:-}" = "full" ]; then ASSET="reversepp-full-aarch64-linux-android"; fi
DEST="${PREFIX:-/data/data/com.termux/files/usr}/bin/reversepp"
if [ "$(uname -m)" != "aarch64" ]; then
  echo "This build is for 64-bit ARM phones (aarch64); this device reports $(uname -m)." >&2
  exit 1
fi
echo "Downloading reversepp ..."
curl -fL "$BASE/$ASSET" -o "$DEST.tmp"
curl -fsL "$BASE/$ASSET.sha256" -o "$DEST.sha256" || true
if [ -s "$DEST.sha256" ] && command -v sha256sum >/dev/null 2>&1; then
  expected="$(cut -d' ' -f1 "$DEST.sha256")"
  actual="$(sha256sum "$DEST.tmp" | cut -d' ' -f1)"
  if [ "$expected" != "$actual" ]; then
    echo "Checksum mismatch, not installing." >&2
    rm -f "$DEST.tmp" "$DEST.sha256"
    exit 1
  fi
fi
rm -f "$DEST.sha256"
chmod +x "$DEST.tmp"
mv "$DEST.tmp" "$DEST"
"$DEST" --version
echo "Installed. Run: reversepp   (or: reversepp libgame.so)"

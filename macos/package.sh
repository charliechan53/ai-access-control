#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"
./build.sh

VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Info.plist)"
ARCH="$(uname -m)"
DIST_DIR="../dist"
APP_PATH="../AI Access Monitor.app"
DMG_NAME="AI-Access-Monitor-${VER}-${ARCH}.dmg"
ZIP_NAME="AI-Access-Monitor-${VER}-${ARCH}.zip"

mkdir -p "$DIST_DIR"
rm -f "$DIST_DIR/$DMG_NAME" "$DIST_DIR/$ZIP_NAME" "$DIST_DIR/SHA256SUMS.txt"

STAGE="$(mktemp -d /tmp/ai-access-monitor-dmg.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
ditto "$APP_PATH" "$STAGE/AI Access Monitor.app"
ln -s /Applications "$STAGE/Applications"

hdiutil create \
  -volname "AI Access Monitor" \
  -srcfolder "$STAGE" \
  -ov \
  -format UDZO \
  "$DIST_DIR/$DMG_NAME" >/dev/null

ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$DIST_DIR/$ZIP_NAME"

(
  cd "$DIST_DIR"
  shasum -a 256 "$DMG_NAME" "$ZIP_NAME" > SHA256SUMS.txt
)

echo "Packaged:"
ls -lh "$DIST_DIR/$DMG_NAME" "$DIST_DIR/$ZIP_NAME" "$DIST_DIR/SHA256SUMS.txt"

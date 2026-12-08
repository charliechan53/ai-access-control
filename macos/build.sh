#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

APP_NAME="../AI Access Monitor.app"
BIN_NAME="AIAccessMonitor"
CONTENTS="$APP_NAME/Contents"
MACOS_DIR="$CONTENTS/MacOS"
RES_DIR="$CONTENTS/Resources"

rm -rf "AI Access Monitor.app" "$APP_NAME"
mkdir -p "$MACOS_DIR" "$RES_DIR"

cp Info.plist "$CONTENTS/Info.plist"
cp ../cc_trust.py "$RES_DIR/cc_trust.py"

# Generate AppIcon.icns
swiftc \
  -O \
  -module-cache-path /tmp/swift-module-cache \
  -framework Cocoa \
  make_icon.swift \
  -o /tmp/make_icon
/tmp/make_icon "$RES_DIR/AppIcon.icns" "AppIcon.png"

swiftc \
  -O \
  -module-cache-path /tmp/swift-module-cache \
  -framework Cocoa \
  -framework WebKit \
  main.swift \
  -o "$MACOS_DIR/$BIN_NAME"

codesign --force --deep --sign - "$APP_NAME"
touch "$APP_NAME"

echo "Built: $(pwd)/$APP_NAME"

if [[ "${1:-}" == "--install" ]]; then
  DEST="/Applications/AI Access Monitor.app"
  rm -rf "$DEST"
  ditto "$APP_NAME" "$DEST"
  echo "Installed: $DEST"
fi

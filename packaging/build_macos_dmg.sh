#!/usr/bin/env bash
set -euo pipefail

# Build Retype.app and a drag-to-Applications .dmg on macOS.
# Optional signing/notarization env vars:
#   MACOS_SIGN_IDENTITY   - Developer ID Application identity (falls back to ad-hoc "-")
#   APPLE_ID, APPLE_APP_PASSWORD, APPLE_TEAM_ID - for xcrun notarytool submit + staple

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VERSION="${RETYPE_VERSION:-$(python3 -c 'import retype; print(retype.__version__)')}"
VERSION="${VERSION#v}"
ARCH="${1:-$(uname -m)}"
case "$ARCH" in
  arm64|aarch64) ARCH_LABEL="arm64" ;;
  x86_64|amd64|x64) ARCH_LABEL="x64" ;;
  *) ARCH_LABEL="$ARCH" ;;
esac

export RETYPE_VERSION="$VERSION"
export RETYPE_ICON_DIR="$REPO_ROOT/build/icons"

echo "==> Generating Retype icons..."
python3 packaging/make_icons.py "$RETYPE_ICON_DIR"

echo "==> Building Retype.app via PyInstaller ($VERSION, $ARCH_LABEL)..."
rm -rf build/retype dist/Retype dist/Retype.app
pyinstaller --noconfirm --clean packaging/retype.spec

APP_BUNDLE="dist/Retype.app"
APP_BIN="$APP_BUNDLE/Contents/MacOS/Retype"

echo "==> Smoke-testing bundled binary..."
"$APP_BIN" --version
"$APP_BIN" test "akuo gkho" | grep -q "שלום"
"$APP_BIN" test "יקךךם" | grep -q "hello"

if [[ -n "${MACOS_SIGN_IDENTITY:-}" ]]; then
  echo "==> Code-signing Retype.app with Developer ID..."
  codesign --force --deep --options runtime --timestamp \
    --entitlements packaging/macos_entitlements.plist \
    --sign "$MACOS_SIGN_IDENTITY" "$APP_BUNDLE"
else
  echo "==> Ad-hoc signing Retype.app (set MACOS_SIGN_IDENTITY for Developer ID signing)..."
  codesign --force --deep --sign - "$APP_BUNDLE"
fi

codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"

DMG_NAME="Retype-${VERSION}-macos-${ARCH_LABEL}.dmg"
DMG_PATH="dist/${DMG_NAME}"
STAGE_DIR="build/dmg-stage"
rm -rf "$STAGE_DIR" "$DMG_PATH"
mkdir -p "$STAGE_DIR"

cp -R "$APP_BUNDLE" "$STAGE_DIR/Retype.app"
ln -s /Applications "$STAGE_DIR/Applications"

echo "==> Creating $DMG_PATH..."
hdiutil create \
  -volname "Retype" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

if [[ -n "${MACOS_SIGN_IDENTITY:-}" ]]; then
  codesign --force --timestamp --sign "$MACOS_SIGN_IDENTITY" "$DMG_PATH"
fi

if [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${MACOS_SIGN_IDENTITY:-}" ]]; then
  echo "==> Submitting $DMG_NAME for Apple notarization..."
  xcrun notarytool submit "$DMG_PATH" \
    --apple-id "$APPLE_ID" \
    --password "$APPLE_APP_PASSWORD" \
    --team-id "$APPLE_TEAM_ID" \
    --wait
  xcrun stapler staple "$DMG_PATH"
fi

ls -lh "$DMG_PATH"
echo "==> Done: $DMG_PATH"

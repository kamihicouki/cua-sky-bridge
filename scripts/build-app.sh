#!/usr/bin/env bash
set -euo pipefail

# CuaSkyBridge.app バンドルをビルドし、ローカルユーザー環境へインストールするスクリプト
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

INSTALL_APP="${INSTALL_APP:-${HOME}/Applications/CuaSkyBridge.app}"
BIN_LINK="${BIN_LINK:-${HOME}/.local/bin/cua-sky-bridge}"
BUNDLE_ID="${BUNDLE_ID:-io.github.kamihicouki.cua-sky-bridge}"
VERSION="0.1.0"

echo "==> Building release binary..."
swift build --package-path "${REPO_DIR}" -c release

RELEASE_BIN="${REPO_DIR}/.build/release/cua-sky-bridge"
if [[ ! -x "${RELEASE_BIN}" ]]; then
  echo "ERROR: release binary not found at ${RELEASE_BIN}" >&2
  exit 1
fi

echo "==> Packaging ${INSTALL_APP}..."
mkdir -p "${INSTALL_APP}/Contents/MacOS"
cp "${RELEASE_BIN}" "${INSTALL_APP}/Contents/MacOS/cua-sky-bridge"
chmod 755 "${INSTALL_APP}/Contents/MacOS/cua-sky-bridge"

cat > "${INSTALL_APP}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>cua-sky-bridge</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>CuaSkyBridge</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSBackgroundOnly</key>
  <true/>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
</dict>
</plist>
EOF

codesign --force --deep --sign - "${INSTALL_APP}" >/dev/null 2>&1 || true

mkdir -p "$(dirname "${BIN_LINK}")"
ln -sf "${INSTALL_APP}/Contents/MacOS/cua-sky-bridge" "${BIN_LINK}"

echo "==> Installed:"
echo "  App bundle: ${INSTALL_APP}"
echo "  CLI link:   ${BIN_LINK}"
"${BIN_LINK}" --version

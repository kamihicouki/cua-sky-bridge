#!/usr/bin/env bash
set -euo pipefail

# CuaSkyBridge.app バンドル（アイコン・メニューバー常駐・初期設定GUI含む）をビルドしインストールするスクリプト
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

echo "==> Generating AppIcon.icns..."
ICON_TMP="$(mktemp -d)"
trap 'rm -rf "${ICON_TMP}"' EXIT
ICONSET_DIR="${ICON_TMP}/AppIcon.iconset"
swift "${SCRIPT_DIR}/generate-icon.swift" "${ICONSET_DIR}"

echo "==> Packaging ${INSTALL_APP}..."
mkdir -p "${INSTALL_APP}/Contents/MacOS" "${INSTALL_APP}/Contents/Resources"
cp "${RELEASE_BIN}" "${INSTALL_APP}/Contents/MacOS/cua-sky-bridge"
chmod 755 "${INSTALL_APP}/Contents/MacOS/cua-sky-bridge"
/usr/bin/iconutil -c icns "${ICONSET_DIR}" -o "${INSTALL_APP}/Contents/Resources/AppIcon.icns"

cat > "${INSTALL_APP}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>ja</string>
  <key>CFBundleDisplayName</key>
  <string>CuaSkyBridge</string>
  <key>CFBundleExecutable</key>
  <string>cua-sky-bridge</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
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
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

# 有効な Developer ID / Apple Development 証明書があれば自動選択し、TCC 権限の継続性を保つ
SIGN_IDENTITY="${SIGN_IDENTITY:-}"
if [[ -z "${SIGN_IDENTITY}" ]]; then
  SIGN_IDENTITIES="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  SIGN_IDENTITY="$(printf '%s\n' "${SIGN_IDENTITIES}" | awk '/Developer ID Application:/ { print $2; exit }')"
  if [[ -z "${SIGN_IDENTITY}" ]]; then
    SIGN_IDENTITY="$(printf '%s\n' "${SIGN_IDENTITIES}" | awk '/Apple Development:/ { print $2; exit }')"
  fi
fi

if [[ -n "${SIGN_IDENTITY}" ]]; then
  echo "==> Code signing with certificate SHA-1: ${SIGN_IDENTITY}"
  codesign --force --deep --sign "${SIGN_IDENTITY}" "${INSTALL_APP}"
else
  echo "WARNING: No Developer ID / Apple Development identity found; using ad-hoc signature (-)." >&2
  echo "         Rebuilding will require re-granting macOS TCC permissions." >&2
  codesign --force --deep --sign - "${INSTALL_APP}"
fi
codesign -dv --verbose=2 "${INSTALL_APP}" 2>&1 | grep -E "Identifier=|Authority=|TeamIdentifier=|Signature=" || true
touch "${INSTALL_APP}"

mkdir -p "$(dirname "${BIN_LINK}")"
ln -sf "${INSTALL_APP}/Contents/MacOS/cua-sky-bridge" "${BIN_LINK}"

echo "==> Installed:"
echo "  App bundle: ${INSTALL_APP}"
echo "  Icon file:  ${INSTALL_APP}/Contents/Resources/AppIcon.icns"
echo "  CLI link:   ${BIN_LINK}"
"${BIN_LINK}" --version

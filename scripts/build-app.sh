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

# 同一種別の証明書が複数ある場合は、有効期限（notAfter）が最も遅い最新の SHA-1 を選ぶ
select_latest_identity() {
  local shas="$1"
  local first_sha
  first_sha="$(printf '%s\n' "${shas}" | head -n 1)"
  if [[ -z "${first_sha}" ]]; then
    return 0
  fi
  if [[ "$(printf '%s\n' "${shas}" | wc -l | tr -d ' ')" -le 1 ]] || ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' "${first_sha}"
    return 0
  fi

  local best_sha
  best_sha="$(
    security find-certificate -a -Z -p 2>/dev/null | python3 -c '
import datetime, re, subprocess, sys

targets = [line.strip().upper() for line in sys.argv[1:] if line.strip()]
target_set = set(targets)
raw = sys.stdin.read()
certs = {}
current_sha = None
pem_lines = []
in_pem = False

for line in raw.splitlines():
    if line.startswith("SHA-1 hash:"):
        current_sha = line.split(":", 1)[1].strip().upper()
        pem_lines = []
        in_pem = False
    elif current_sha in target_set and "-----BEGIN CERTIFICATE-----" in line:
        in_pem = True
        pem_lines = [line]
    elif in_pem:
        pem_lines.append(line)
        if "-----END CERTIFICATE-----" in line:
            certs[current_sha] = "\n".join(pem_lines) + "\n"
            in_pem = False

best_sha = targets[0]
best_ts = None
for sha in targets:
    pem = certs.get(sha)
    if not pem:
        continue
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-enddate"],
        input=pem,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        continue
    m = re.search(r"notAfter=(.+)", proc.stdout)
    if not m:
        continue
    normalized = " ".join(m.group(1).strip().split())
    try:
        dt = datetime.datetime.strptime(normalized, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        continue
    ts = dt.timestamp()
    if best_ts is None or ts > best_ts:
        best_ts = ts
        best_sha = sha

print(best_sha)
' ${shas} 2>/dev/null || true
  )"
  printf '%s\n' "${best_sha:-${first_sha}}"
}

# 有効な Developer ID / Apple Development 証明書があれば自動選択し、TCC 権限の継続性を保つ
SIGN_IDENTITY="${SIGN_IDENTITY:-}"
if [[ -z "${SIGN_IDENTITY}" ]]; then
  SIGN_IDENTITIES="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  CANDIDATE_SHAS="$(printf '%s\n' "${SIGN_IDENTITIES}" | awk '/Developer ID Application:/ { print $2 }')"
  if [[ -z "${CANDIDATE_SHAS}" ]]; then
    CANDIDATE_SHAS="$(printf '%s\n' "${SIGN_IDENTITIES}" | awk '/Apple Development:/ { print $2 }')"
  fi
  SIGN_IDENTITY="$(select_latest_identity "${CANDIDATE_SHAS}")"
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

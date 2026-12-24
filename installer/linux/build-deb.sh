#!/usr/bin/env bash
# Builds dist/secure-data-wipe.deb (Debian 12+, Ubuntu 22.04+). Needs dpkg-deb. On Windows or macOS use Docker:
#   docker run --rm -v "$PWD":/src -w /src debian:12-slim bash installer/linux/build-deb.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
AGENT=secure-data-wipe-agent
VERSION="$(sed -n 's/^APP_VERSION = "\([0-9.]*\)\(-[a-z0-9.]*\)\{0,1\}"$/\1\2/p' "$AGENT/secure_data_wipe_agent.py" | sed 's/-/~/')"   # 0.9.0~beta sorts before 0.9.0
[ -n "$VERSION" ] || { echo "APP_VERSION was not found in the agent" >&2; exit 1; }
PKG="$(mktemp -d)"; trap 'rm -rf "$PKG"' EXIT
chmod 755 "$PKG"

install -Dm644 "$AGENT/secure_data_wipe_agent.py" "$PKG/usr/share/secure-data-wipe/secure_data_wipe_agent.py"
install -Dm644 "$AGENT/icon.png" "$PKG/usr/share/secure-data-wipe/icon.png"
install -Dm644 "$AGENT/icon.png" "$PKG/usr/share/icons/hicolor/256x256/apps/secure-data-wipe.png"
install -Dm644 installer/linux/secure-data-wipe.desktop "$PKG/usr/share/applications/secure-data-wipe.desktop"
install -Dm755 installer/linux/secure-data-wipe "$PKG/usr/bin/secure-data-wipe"
install -Dm644 LICENSE "$PKG/usr/share/doc/secure-data-wipe/copyright"
install -Dm755 installer/linux/prerm "$PKG/DEBIAN/prerm"
cat > "$PKG/DEBIAN/control" <<CONTROL
Package: secure-data-wipe
Version: $VERSION
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.10), python3-tk, xdg-utils
Installed-Size: $(du -sk "$PKG/usr" | cut -f1)
Maintainer: Secure Data Wipe <noreply@example.com>
Description: Secure data wiping with blockchain certificate verification
 Overwrites and deletes chosen files or folders, checks the result, and
 creates a certificate that a Secure Data Wipe server records on its blockchain.
CONTROL
mkdir -p dist
dpkg-deb --root-owner-group --build "$PKG" dist/secure-data-wipe.deb

#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "[WirePulse] Compilando binario nativo C11..."
make clean
make

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"

mkdir -p "$BIN_DIR" "$APP_DIR" "$ICON_DIR"
install -m 0755 "$ROOT/wirepulse" "$BIN_DIR/wirepulse"
install -m 0644 "$ROOT/icon.svg" "$ICON_DIR/wirepulse.svg"

cat > "$APP_DIR/wirepulse.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=WirePulse
Comment=Cliente nativo Linux Kernel WireGuard + Kill-Switch nftables
Exec=${BIN_DIR}/wirepulse
Icon=${ICON_DIR}/wirepulse.svg
Terminal=false
Categories=Network;Security;
StartupNotify=true
EOF

chmod +x "$APP_DIR/wirepulse.desktop"
echo "[WirePulse] Instalado en ${BIN_DIR}/wirepulse"
echo "[WirePulse] Lanzador creado en ${APP_DIR}/wirepulse.desktop"


#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"

mkdir -p "$APP_DIR" "$ICON_DIR"

chmod +x "$REPO_DIR/scripts/launch-saludmovil.sh"
cp "$REPO_DIR/assets/saludmovil.svg" "$ICON_DIR/saludmovil.svg"

cat >"$APP_DIR/saludmovil.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=SaludMovil
GenericName=Android Optimizer Hub
Comment=Cockpit web local para diagnosticar y optimizar dispositivos Android por ADB
Exec=$REPO_DIR/scripts/launch-saludmovil.sh
Path=$REPO_DIR
Icon=saludmovil
Terminal=false
Categories=Utility;System;
Keywords=Android;ADB;Xiaomi;Redmi;Optimizador;SaludMovil;
StartupNotify=true
EOF

chmod +x "$APP_DIR/saludmovil.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "Lanzador instalado en: $APP_DIR/saludmovil.desktop"

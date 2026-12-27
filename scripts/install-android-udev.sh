#!/usr/bin/env bash
set -euo pipefail

# Instala reglas udev para acceso USB ADB/Fastboot sin errores de permisos en Linux Mint / Ubuntu.
RULES_FILE="/etc/udev/rules.d/51-android.rules"

VENDORS=(
  "22b8" # Motorola
  "2717" # Xiaomi / Redmi / POCO
  "04e8" # Samsung
  "18d1" # Google / Pixel
  "2a70" # OnePlus
  "12d1" # Huawei
  "0bb4" # HTC
  "0fce" # Sony
  "22d9" # OPPO / Realme
  "2d95" # Vivo
  "1004" # LG
  "17ef" # Lenovo
  "19d2" # ZTE
  "2b4c" # Nothing
  "0b05" # ASUS
  "0e8d" # MediaTek
  "05c6" # Qualcomm
  "0489" # Nokia / Foxconn
  "2ae5" # Fairphone
)

TMP_RULES="$(mktemp)"
trap 'rm -f "$TMP_RULES"' EXIT

{
  echo "# Reglas udev para dispositivos Android (generado por SaludMovil)"
  for vid in "${VENDORS[@]}"; do
    echo "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"${vid}\", MODE=\"0666\", GROUP=\"plugdev\""
  done
} > "$TMP_RULES"

echo "Instalando ${RULES_FILE} (requiere sudo)..."
sudo cp "$TMP_RULES" "$RULES_FILE"
sudo chmod 0644 "$RULES_FILE"

if getent group plugdev >/dev/null 2>&1; then
  sudo usermod -aG plugdev "${USER}" || true
fi

sudo udevadm control --reload-rules
sudo udevadm trigger

echo "Reglas udev instaladas correctamente. Desconecta y vuelve a conectar tu teléfono por USB."

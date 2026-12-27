# SaludMovil — Detección Universal Android (USB/ADB/Fastboot) y Modo Experto de Cambio de OS (v2.0)

**Fecha:** 2026-12-25  
**Proyecto:** SaludMovil (Cockpit Web Local sobre `redmi-ai`)  
**Alcance:** Dos bloques secuenciales: (1) Detección universal automática de cualquier Android por USB/ADB/Fastboot + diagnóstico de hardware; (2) Módulo separado "Modo Experto / Cambio de OS" guiado paso a paso con verificación de codename, bootloader y SHA256.

---

## 1. Problema y objetivo

1. **Detección limitada hoy:** SaludMovil solo consulta `adb devices -l`, por lo que al conectar otro Android (ej. un **Motorola Moto G 3rd Gen `XT1541`** con ID USB `22b8:2e82` en modo MTP o un equipo en modo Fastboot), la interfaz no lo detecta.
2. **Cambio de sistema operativo (Fase 6):** El usuario quiere poder cambiar el sistema operativo (instalar una Custom ROM como LineageOS / Recovery) en sus propios dispositivos desde SaludMovil, de forma guiada y segura para evitar *bricks*.

---

## 2. Bloque 1 — Detección Universal Android (USB + ADB + Fastboot)

### 2.1. Escáner multicanal (`redmi_ai/android/usb_discovery.py` + `fastboot.py`)
Consultar en vivo cada **2–3 segundos** (cuando la app esté abierta) tres fuentes:
1. **`adb devices -l`:** dispositivos en estado `device`, `unauthorized`, `offline`, `recovery`, `sideload`.
2. **`fastboot devices`:** dispositivos conectados en modo Bootloader/Fastboot (si `fastboot` está instalado; si no, reportar `fastboot_not_found` con instrucción `sudo apt install android-tools-fastboot`).
3. **`lsusb`:** filtrar por tabla de Vendor IDs Android conocidos (`22b8` Motorola, `2717` Xiaomi, `04e8` Samsung, `18d1` Google, `2a70` OnePlus, `12d1` Huawei, `0bb4` HTC, `0fce` Sony, `22d9` OPPO/Realme, `2d95` Vivo, `1004` LG, `17ef` Lenovo, `19d2` ZTE, `2b4c` Nothing, etc.) para detectar cualquier teléfono conectado aunque aún no tenga Depuración USB activa.

### 2.2. Comportamiento automático en la UI
- **Si el dispositivo está en `adb device` (autorizado):** se selecciona/conecta automáticamente y extrae toda la ficha de hardware (marca, modelo, **codename** `ro.product.device`, SoC/CPU, arquitectura ABI, RAM/ZRAM, batería, versión de Android, capa del fabricante, soporte Treble, particiones A/B `ro.boot.slot_suffix`, estado de bootloader `ro.boot.verifiedbootstate` / `ro.boot.flash.locked`).
- **Si está en `fastboot`:** se muestra con badge **Fastboot** y ejecuta `fastboot getvar all` (solo lectura) para extraer codename (`product`), estado de bootloader (`unlocked`), ranura activa (`current-slot`) y particiones.
- **Si solo aparece por `lsusb` (modo MTP/carga sin ADB) o en `adb unauthorized`:**
  - Aparece en el selector/banner superior con la marca/modelo USB detectado (ej. *Motorola PCS XT1541 — Sin Depuración USB*).
  - Muestra un **mini asistente de 3 pasos específico para esa marca** para activar Depuración USB y marcar *"Permitir siempre desde esta computadora"* (una sola vez).
  - En el momento en que el usuario acepta en la pantalla del teléfono, el polling detecta el cambio a `adb device` y lanza el escaneo de hardware automáticamente.
- **Reglas `udev` en Linux Mint:** incluir script auxiliar opcional (ej. `scripts/install-android-udev.sh`) con las reglas `51-android.rules` para que Linux Mint otorgue acceso USB sin errores de permisos a todas las marcas Android.

---

## 3. Bloque 2 — Módulo "Modo Experto / Cambio de OS" (Fase 6)

### 3.1. Compuerta de seguridad obligatoria
- **Desactivado por defecto:** oculto/bloqueado hasta que el usuario active el interruptor **"Modo Experto (Bootloader y ROMs)"** en **Ajustes** (con advertencia explícita de pérdida de datos y riesgo de *brick*).
- **Confirmación escrita por codename:** antes de cada operación de bootloader o flasheo, el modal exige escribir el **codename exacto** del dispositivo conectado (ej. `osprey` o `gale`).
- **Prohibida la ejecución autónoma por IA:** ningún agente externo ni automatización puede ejecutar endpoints de flasheo/bootloader sin el flag de Modo Experto y la confirmación humana en la interfaz local `127.0.0.1` con token de sesión.

### 3.2. Asistente guiado en 4 pasos
1. **Paso 1 — Diagnóstico de compatibilidad:** muestra codename exacto, arquitectura, particiones A/B o A-only, estado del bootloader (`locked` / `unlocked`) y verifica si `fastboot` está instalado en Linux Mint.
2. **Paso 2 — Selección y verificación de archivos:**
   - Muestra enlaces de referencia oficiales según el codename (ej. Wiki oficial de LineageOS / TWRP para `<codename>`).
   - Permite seleccionar un archivo local de Recovery (`.img`) o ROM (`.zip`) y **verifica obligatoriamente su hash SHA256** contra el hash pegado por el usuario antes de habilitar el flasheo.
3. **Paso 3 — Reinicio guiado a Bootloader / Recovery:** botones seguros para `adb reboot bootloader` y `adb reboot recovery` (con instrucciones si el usuario debe usar botones físicos).
4. **Paso 4 — Flasheo controlado con salida en vivo:**
   - Soporte para `fastboot flash recovery <img_path>`, `fastboot boot <img_path>`, `adb sideload <zip_path>` y (solo si el fabricante lo soporta por fastboot estándar y el usuario confirma con codename) consulta/guía de `fastboot oem get_unlock_data` / `fastboot flashing unlock`.
   - Consola de salida en vivo (streaming WebSocket/log) + registro completo en `logs/operations.jsonl`.

---

## 4. Pruebas y verificación

- Pruebas unitarias con mocks para:
  - Parser de `lsusb` (incluyendo Motorola `22b8:2e82`, Xiaomi `2717`, Samsung `04e8`), `adb devices -l` y `fastboot devices` / `fastboot getvar all`.
  - Verificación SHA256 de imágenes/ZIPs y rechazo cuando el hash no coincide.
  - Compuerta de Modo Experto: rechazo HTTP 403 si Modo Experto está desactivado o si el codename escrito no coincide exactamente con el dispositivo conectado.
- Mantener pasando toda la suite existente (`python3 -m unittest discover -s tests -v`).

# SaludMovil — Diseño del Cockpit Web Local (v1)

**Fecha:** 2026-12-18  
**Proyecto:** SaludMovil (construido sobre el núcleo CLI `redmi-ai`)  
**Plataforma:** Linux Mint (PC) ↔ Android / HyperOS (inicialmente Xiaomi Redmi 13C / `23100RN82L`, extensible a cualquier Android)

---

## 1. Intención y propósito

**SaludMovil** evoluciona la CLI `redmi-ai` hacia un panel de control visual local en Linux Mint para diagnosticar, monitorear en vivo y optimizar teléfonos Android por ADB **sin necesidad de root**.

El usuario quiere conectar su teléfono por USB, ver de inmediato qué está frenando el dispositivo (batería, hardware, RAM/ZRAM, CPU, procesos y anuncios), aplicar optimizaciones con clics seguros y reversibles, y contar con una mini terminal integrada para operar agentes de IA (`opencode`, `codex`, `claude`, `agy`) o instalar APKs/repositorios directamente desde la misma interfaz.

---

## 2. Objetivos, No-Objetivos y Anti-Objetivos

### Objetivos (v1)
1. **Detección y escaneo automático por USB:** al conectar el dispositivo, seleccionar el serial y extraer automáticamente hardware, batería, RAM/ZRAM, CPU, almacenamiento, apps, permisos y diagnóstico de anuncios.
2. **Dashboard de rendimiento y estado en vivo:** refresco ligero automático cada **3–5 segundos** (batería, RAM/ZRAM, CPU) + botón de re-escaneo completo manual.
3. **Detector de cuellos de botella y optimizador con clics:** identificar qué apps/procesos consumen más memoria, CPU o muestran señales de publicidad, permitiendo:
   - Deshabilitar apps (`pm disable-user --user 0`).
   - Revocar permisos en tiempo de ejecución (`pm revoke`).
   - Desinstalar apps de usuario (`pm uninstall`) y apps de sistema **no críticas** (`pm uninstall -k --user 0`, reversible con `cmd package install-existing <PKG>`).
4. **Mini terminal real (PTY) integrada:** panel lateral/desplegable con pestañas y botones de acceso rápido (`Bash`, `Opencode`, `Codex`, `Claude`, `agy`) que hereda automáticamente el dispositivo USB seleccionado (`ANDROID_SERIAL` / `--serial`).
5. **Extras integrados en v1:**
   - **Historial con botón "Deshacer" (Rollback)** leyendo `logs/operations.jsonl`.
   - **Botón `scrcpy`** para abrir y controlar la pantalla del teléfono en vivo.
   - **Instalador de APKs / Releases de GitHub** en un clic (`adb install`).
   - **Cambio a ADB por Wi-Fi** en un clic (`adb tcpip 5555` / conexión TCP/IP).
   - **Vigilante de anuncios en vivo** (`ads --watch`) visible en tiempo real en la interfaz.

### No-Objetivos (v1)
- No requiere ni instala **root**, Magisk, desbloqueo de bootloader ni ROM personalizada.
- No modifica ZRAM a nivel de kernel (requiere root); muestra el uso real de ZRAM en modo lectura y ofrece un acceso directo para abrir *Extensión de memoria* en los ajustes de HyperOS.
- No expone el servidor a la red local ni a internet.

### Anti-Objetivos (qué sería un fallo aunque funcione técnicamente)
- Ejecutar modificaciones sin confirmación explícita del usuario.
- Permitir desinstalar o deshabilitar paquetes críticos del sistema protegidos por `redmi_ai/security/policies.py`.
- Exponer datos personales (correos, IMEI, serial completo, texto de notificaciones, nombres de archivos personales) por defecto sin `--include-sensitive`.

---

## 3. Restricciones técnicas y de seguridad

- **Solo `127.0.0.1` + token local de sesión:** el servidor web escucha únicamente en `localhost` y exige un token aleatorio generado al iniciar la sesión (inyectado al abrir la ventana).
- **Modal de confirmación obligatorio (Human-in-the-Loop):** toda acción que modifique el dispositivo (deshabilitar, revocar permiso, desinstalar, instalar APK, rollback) debe mostrar un modal con:
  1. Qué cambia exactamente.
  2. Riesgos y advertencia reforzada si es app de sistema no crítica.
  3. Comando exacto de reversión.
- **Auditoría completa:** toda acción ejecutada desde la web se registra en `logs/operations.jsonl` con marca de tiempo, motivo, estado previo y comando de reversión.
- **Reutilización del núcleo existente:** el backend web llama directamente a los módulos de `redmi_ai/android/`, `redmi_ai/security/` y `redmi_ai/commands/` sin duplicar lógica ADB.
- **Degradación controlada:** si un comando ADB excede timeout o HyperOS lo restringe (ej. `du`/`find` en almacenamiento FUSE grande), la UI muestra `unavailable` con explicación clara sin bloquear el resto del dashboard.

---

## 4. Enfoques evaluados

| Enfoque | Pros | Contras | Decisión |
|---|---|---|---|
| **1. App Web Local (Python + UI web en ventana tipo app)** | Reutiliza 100% de `redmi_ai/`, gráficas fluidas, terminal PTY real (`xterm.js`), rápida de iterar y ligera en Linux Mint. | Requiere servidor local en `.venv` (ej. FastAPI + Uvicorn/WebSockets) y abre en ventana del navegador. | **Elegida** |
| **2. App de Escritorio Nativa (Electron / Tauri)** | Ventana nativa independiente con binario propio. | Mucho más pesada de compilar y mantener (Node/Chromium o Rust + Python). | Descartada para v1 |
| **3. Dashboard en Terminal (TUI con Textual)** | Muy ligera, 100% Python. | Peor experiencia visual para gráficas y muy incómoda para embeber otra terminal (`opencode`/`codex`). | Descartada |

---

## 5. Arquitectura propuesta (v1)

```text
Linux Mint (PC)
├── SaludMovil Web UI (HTML/CSS/JS + xterm.js)
│   ├── Barra superior: selector USB, estado conexión, botón Wi-Fi ADB, botón scrcpy, re-escanear
│   ├── Dashboard: tarjetas de Hardware, Batería, RAM/ZRAM (+ acceso a ajustes HyperOS), CPU, Almacenamiento
│   ├── Optimizador: tabla de procesos/apps que frenan el equipo + acciones (Deshabilitar / Revocar / Desinstalar)
│   ├── Vigilante de anuncios: modo pasivo + ads --watch en vivo
│   ├── Instalador: carga de APK local o URL de GitHub Releases -> adb install
│   ├── Historial & Rollback: lectura de logs/operations.jsonl con botón "Deshacer"
│   └── Drawer lateral/inferior: Mini Terminal PTY con pestañas (Bash, Opencode, Codex, Claude, agy)
│
└── Backend Local (`redmi-ai ui` / `saludmovil ui`, 127.0.0.1 + token)
    ├── API REST: /api/devices, /api/inspect, /api/telemetry, /api/actions/*, /api/history, /api/install, /api/wifi, /api/scrcpy
    ├── WebSocket /ws/telemetry: métricas ligeras cada 3–5 s
    ├── WebSocket /ws/ads-watch: stream en vivo de ventanas/anuncios
    └── WebSocket /ws/terminal: PTY real con env ANDROID_SERIAL=<serial>
```

---

## 6. Decisiones dejadas al implementador

- Elección exacta de librería de gráficas ligera en el frontend (Chart.js, uPlot o SVG nativo).
- Estructura exacta de endpoints y manejo de concurrencia en FastAPI/Starlette + `pty` de Python para la mini terminal.
- Estrategia de empaquetado del comando `saludmovil` como alias/entrypoint en `pyproject.toml` junto a `redmi-ai` para mantener compatibilidad hacia atrás.
- Optimización de timeouts o escaneo progresivo de almacenamiento FUSE para mejorar la experiencia en dispositivos con >100 GB usados.

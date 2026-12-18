# AGENTS.md — Guía Operativa para Agentes (`redmi-ai`)

Este repositorio implementa **REDMI-AI**, una CLI modular en Python 3.12 (`redmi-ai` / `python3 -m redmi_ai`) para diagnosticar, inspeccionar, investigar publicidad y administrar de forma controlada dispositivos Android/HyperOS por USB ADB desde Linux Mint (objetivo inicial: Xiaomi Redmi 13C / `23100RN82L`).

Esta guía aplica a **Codex CLI**, **Opencode**, **Claude**, **agy (Antigravity)** y cualquier otro agente de terminal.

---

## Reglas obligatorias de seguridad y privacidad

1. **Comandos de solo lectura primero:**
   - Empieza siempre diagnosticando con los subcomandos de solo lectura (`status`, `inspect`, `apps`, `permissions`, `storage`, `processes`, `ads`, `report`) antes de sugerir cambios.
   - Usa la CLI de `redmi-ai` en lugar de invocar comandos `adb shell` ad-hoc cuando exista un subcomando compatible.

2. **Nunca omitir la confirmación humana en TTY:**
   - Ningún agente puede ejecutar modificaciones del dispositivo sin aprobación manual interactiva del usuario en una terminal TTY real.
   - **Prohibido** canalizar respuestas (`echo SI | ...`, `yes`, expect, pty sintéticos) para saltar la confirmación humana (`require_human_confirmation`).
   - **Prohibido** ejecutar acciones destructivas o fuera del alcance MVP: `pm uninstall`, borrado de archivos personales, desbloqueo de bootloader, flasheo de particiones/firmware o instalación de root.
   - Los paquetes críticos protegidos (`redmi_ai/security/policies.py`: `android`, `com.android.systemui`, `com.miui.home`, `com.miui.securitycenter`, `com.xiaomi.finddevice`, etc.) no deben deshabilitarse ni modificarse.

3. **Nunca pasar `--include-sensitive` sin permiso explícito:**
   - Por defecto, `redmi-ai` oculta seriales completos (`***XXXX`), correos, IMEIs, teléfonos, contenido de notificaciones y nombres de archivos personales (`<archivo-oculto>.<ext>`).
   - **No uses `--include-sensitive`** a menos que el usuario lo haya autorizado de forma explícita para la consulta actual.

4. **Evidencia verificable y cero invenciones:**
   - Cita siempre los hallazgos reales y verificables de la salida de `redmi-ai` o de los informes guardados en `reports/`.
   - Nunca afirmes que una aplicación genera anuncios sin evidencia registrada, nivel de confianza (`Alta`, `Media`, `Baja`), acción recomendada y riesgos.
   - Si HyperOS/Android restringe un comando y aparece como `unavailable`, repórtalo tal cual; nunca fabriques datos ni capacidades no observadas.

---

## Uso de la CLI (`redmi-ai` / `python3 -m redmi_ai`)

Si el binario `redmi-ai` no está en el `PATH` del entorno actual, ejecuta exactamente lo mismo con `python3 -m redmi_ai`.

### Banderas globales (válidas antes o después del subcomando)

- `--serial <SERIAL>`: selecciona el dispositivo objetivo cuando hay más de uno conectado.
- `--json`: emite salida estructurada en JSON (útil para análisis automatizado).
- `--include-sensitive`: desactiva la redacción de PII (**solo con autorización explícita del usuario**).

### Subcomandos de solo lectura disponibles

| Subcomando | Propósito | Ejemplo |
|---|---|---|
| `status` | Verificar conexión ADB, serial y resumen del dispositivo | `python3 -m redmi_ai status --json` |
| `inspect` | Diagnóstico completo en pantalla (Markdown o JSON) | `python3 -m redmi_ai inspect` |
| `apps` | Inventario y clasificación de apps (`--filter all\|system\|user\|disabled\|ads`, `--package PKG`) | `python3 -m redmi_ai apps --filter ads` |
| `permissions` | Superposición (`SYSTEM_ALERT_WINDOW`), accesibilidad y `--package PKG` | `python3 -m redmi_ai permissions --json` |
| `storage` | Particiones, directorios `/sdcard/*` y archivos grandes (`--min-large-mb N`) | `python3 -m redmi_ai storage` |
| `processes` | Top procesos por memoria PSS y CPU (`--limit N`) | `python3 -m redmi_ai processes --limit 10` |
| `ads` | Investigación multi-señal de publicidad; `--watch SECONDS` vigila ventanas activas | `python3 -m redmi_ai ads --json` |
| `report` | Genera y guarda informe en `reports/` (`--output-dir DIR`, `.md` o `.json` con `--json`) | `python3 -m redmi_ai report` |

### Subcomandos de administración controlada (solo confirmación humana en TTY)

> **Recordatorio crítico para agentes:** Ningún agente puede ejecutar estos comandos ni canalizar confirmaciones (`SI`/`CONFIRMAR`) hacia ellos. Sin una terminal TTY real, la CLI aborta antes de contactar ADB y registra el intento en `logs/operations.jsonl`. Solo el usuario humano puede ejecutarlos y aprobarlos manualmente en su terminal.

| Subcomando | Propósito | Ejemplo |
|---|---|---|
| `app disable <PKG>` | Deshabilitar paquete para el usuario `0` (`pm disable-user --user 0`, reversible con `pm enable`) | `python3 -m redmi_ai app disable com.miui.msa.global --reason "Quitar anuncios"` |
| `app enable <PKG>` | Re-habilitar paquete deshabilitado (`pm enable`, reversible con `pm disable-user --user 0`) | `python3 -m redmi_ai app enable com.miui.msa.global` |
| `permission revoke <PKG> <PERM>` | Revocar permiso en tiempo de ejecución (`pm revoke`, reversible con `pm grant`) | `python3 -m redmi_ai permission revoke com.example.app android.permission.CAMERA` |

Opciones comunes: `--reason <texto>` (por defecto `"Solicitud manual del usuario"`) y `--logs-dir <DIR>` (por defecto `logs/`).

---

## Estructura del proyecto y pruebas

- `redmi_ai/android/`: runner ADB (`adb.py`) e inspectores (`device.py`, `packages.py`, `permissions.py`, `storage.py`, `processes.py`, `ads.py`, `telemetry.py`).
- `redmi_ai/security/`: sanitizador PII (`sanitizer.py`), políticas de paquetes protegidos (`policies.py`), compuerta TTY (`approval.py`) y auditoría JSONL (`audit.py`).
- `redmi_ai/commands/`: orquestación de informes (`inspection.py`), acciones controladas (`applications.py`) y funciones web de SaludMovil (`extras.py`).
- `redmi_ai/web/`: servidor HTTP/WebSocket local en `127.0.0.1` con token de sesión (`server.py`, `ws.py`, `pty_manager.py`, `static/`).
- `redmi_ai/cli.py`, `redmi_ai/__main__.py` y `saludmovil/`: puntos de entrada CLI (`redmi-ai` / `saludmovil`, incluyendo `ui`).
- `reports/`: destino por defecto de informes generados (`.md` y `.json` ignorados por git).
- `logs/`: bitácora de operaciones (`operations.jsonl` ignorado por git).
- `tests/`: pruebas unitarias en Python stdlib `unittest` (`python3 -m unittest discover -s tests -v`).

### Cockpit Web Local (`ui`)
- Para iniciar el panel visual local en `127.0.0.1` con token aleatorio de sesión: `python3 -m saludmovil ui` o `python3 -m redmi_ai ui`.
- Ningún agente debe eludir el modal de confirmación humano en la web ni invocar `/api/actions/execute` o `/api/rollback` con `confirmed: true` sin autorización explícita del usuario.

# SaludMovil — Diseño de Página "Consumo en vivo" (v1.2)

**Fecha:** 2026-12-18  
**Proyecto:** SaludMovil (Cockpit Web Local sobre `redmi-ai`)  
**Alcance:** Nueva página `Consumo en vivo` en el sidebar para visualizar en tiempo real todo lo que consume RAM y CPU en el dispositivo.

---

## 1. Problema y objetivo

En el Dashboard actual solo se ven los indicadores generales (porcentaje de RAM/CPU) y un resumen acotado, por lo que el usuario no puede ver **en tiempo real todos los procesos y aplicaciones que están consumiendo la RAM del dispositivo**.

El objetivo es añadir una página dedicada en el sidebar —**`Consumo en vivo`**— que funcione como un "Monitor del sistema / Administrador de tareas" en tiempo real para el teléfono conectado por ADB (100% sin root).

---

## 2. Funcionalidad de la página `Consumo en vivo`

### 2.1. Navegación
- Añadir el ítem **`Consumo en vivo`** en el sidebar de `redmi_ai/web/static/index.html` (con ícono de actividad/monitor, ej. `monitoring` o `memory`), siguiendo el estilo Stitch actual.

### 2.2. Panel superior de resumen en tiempo real
- **Barra de estado en vivo:** indicador de refresco activo (cada 3–5 s), selector de intervalo (ej. `3s`, `5s`, `10s`), y botón **Pausar / Reanudar** para poder inspeccionar la tabla sin que salte.
- **Tarjetas compactas en vivo:**
  - RAM usada / total + barra de distribución (Apps, Sistema/Kernel, Libre).
  - ZRAM usada / total (solo lectura).
  - Carga de CPU actual + total de procesos activos.
  - Temperatura y nivel de batería.

### 2.3. Tabla completa de consumo de RAM y CPU en vivo
- Muestra la lista completa (o top configurable, ej. 30 / 50 / Todos) de **procesos y aplicaciones consumiendo RAM y CPU en tiempo real** usando `dumpsys meminfo` y `top -n 1 -b` (reutilizando `redmi_ai/android/processes.py` y `telemetry.py`).
- Columnas claras:
  - **App / Proceso** (nombre del paquete + etiqueta si es de Usuario o Sistema).
  - **RAM (PSS en MB)** + barra visual proporcional al consumo.
  - **CPU (%)**.
  - **PID / Estado** (primer plano / segundo plano si está disponible).
  - **Acción rápida:** botón para ir a optimizar / deshabilitar esa app (pasando siempre por el modal de confirmación y `policies.py`, bloqueando paquetes críticos).
- **Controles de tabla:**
  - Buscador instantáneo por nombre de paquete/proceso.
  - Ordenar por **RAM (mayor a menor)** por defecto, o por **CPU (%)** o **Nombre**.
  - Filtro rápido: `Todos`, `Solo Usuario`, `Solo Sistema`.

---

## 3. Backend y transporte

- Extender el stream de WebSocket existente (`/ws/telemetry`) o crear `/ws/live-monitor` (o `GET /api/live-monitor?serial=<SERIAL>&limit=50`) para enviar en cada tick:
  - Métricas de RAM, ZRAM, CPU y batería.
  - Lista ordenada de procesos con `package`/`name`, `pid`, `ram_mb` (PSS), `cpu_pct`, `is_system`, `is_protected`.
- El polling de procesos detallados solo debe correr activamente cuando el usuario esté en la vista `Consumo en vivo` (y respetar el botón **Pausar**), para no sobrecargar ADB ni el teléfono cuando esté en otras pestañas.

---

## 4. Seguridad, privacidad y pruebas

- Mantener **100% sin root**, sanitización PII por defecto, token local de sesión en `127.0.0.1` y bloqueo de paquetes críticos (`redmi_ai/security/policies.py`).
- Agregar pruebas unitarias con mocks de ADB para el endpoint/payload de consumo en vivo y verificar la suite completa (`python3 -m unittest discover -s tests -v`).

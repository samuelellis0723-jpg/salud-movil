# SaludMovil — Diseño de Sugerencias de Optimización y Página de Análisis (v1.1)

**Fecha:** 2026-12-18  
**Proyecto:** SaludMovil (Cockpit Web Local sobre `redmi-ai`)  
**Alcance:** Ampliación de la vista `Optimizador` + nueva página `Análisis` en el sidebar.

---

## 1. Intención y propósito

Al usar SaludMovil v1, el usuario necesita dos mejoras concretas para que la app sea realmente accionable en el día a día:
1. **Optimizador inteligente con sugerencias y "Optimizar todo":** en lugar de solo listar procesos y apps, el Optimizador debe analizar automáticamente qué está frenando el dispositivo, mostrar **sugerencias claras de qué programas deshabilitar o desinstalar**, y ofrecer un botón **"Optimizar todo"** con checklist de confirmación segura y Rollback.
2. **Nueva página `Análisis` con historial persistente:** un espacio dedicado en el sidebar para ejecutar un análisis completo del dispositivo con un botón y guardar cada snapshot en un **historial de análisis** consultable en cualquier momento.

---

## 2. Funcionalidad 1: Optimizador con Sugerencias y "Optimizar todo"

### 2.1. Motor de recomendaciones (`redmi_ai/commands/optimization.py` o extensión de `extras.py`)
A partir de los datos reales de `inspect` (`packages`, `processes`, `ads`, `permissions`, `storage`), generar una lista estructurada de **sugerencias de optimización**, cada una con:
- `id`: identificador único de la sugerencia.
- `package`: nombre del paquete objetivo.
- `action`: `"disable"` (por defecto para bloatware/sistema no crítico/anuncios) o `"uninstall"` (solo apps de usuario no críticas o sistema no crítico con advertencia reforzada; **nunca** paquetes críticos de `redmi_ai/security/policies.py`).
- `category`: `"ads"` (publicidad), `"bloatware"` (apps preinstaladas innecesarias), `"heavy_ram"` (alto consumo de RAM/procesos en segundo plano), `"overlay"` (permiso de superposición sospechoso).
- `reason`: explicación clara en español con evidencia verificable (ej. "Consume 310 MB de RAM en segundo plano y está marcada como fuente de anuncios (Confianza Alta)").
- `confidence`: `"Alta" | "Media" | "Baja"`.
- `reversible`: `true` + `rollback_command` exacto.
- `selected_by_default`: `true` para sugerencias seguras de confianza `Alta`/`Media`; `false` para sugerencias de menor confianza o desinstalaciones agresivas.

### 2.2. Interfaz en la vista `Optimizador`
- **Tarjeta superior de Resumen y Sugerencias:**
  - Muestra cuántas optimizaciones se detectaron (ej. "5 apps recomendadas para deshabilitar/desinstalar").
  - Botón principal **"Optimizar todo"**.
- **Sección de Programas Recomendados (Deshabilitar / Desinstalar):**
  - Tarjetas o tabla filtrable con cada programa sugerido, su motivo, nivel de confianza y botón individual (**Deshabilitar** o **Desinstalar**).
  - Mantiene debajo la tabla completa de procesos/apps para control manual.
- **Modal de Confirmación de "Optimizar todo" (Human-in-the-Loop):**
  - Muestra una **checklist interactiva** con todas las acciones sugeridas (marcadas según `selected_by_default`), permitiendo al usuario desmarcar cualquiera antes de ejecutar.
  - Muestra el resumen de impacto, riesgos (con advertencia reforzada si incluye alguna app de sistema no crítica) y garantiza que cada acción aplicada queda registrada individualmente en `logs/operations.jsonl` para poder revertirla desde **Historial / Rollback**.
  - Ejecuta el lote secuencialmente por backend (`/api/actions/batch` o equivalente) devolviendo el resultado por cada paquete (éxito / omitido / error).

---

## 3. Funcionalidad 2: Nueva página `Análisis` en el Sidebar

### 3.1. Navegación
- Añadir el ítem **`Análisis`** en el sidebar de [index.html](file:///home/panterita/movil/redmi_ai/web/static/index.html) (con ícono de diagnóstico/analytics, siguiendo exactamente el estilo Stitch actual).

### 3.2. Flujo de la página `Análisis`
- **Cabecera con botón principal "Analizar dispositivo":**
  - Al pulsarlo, ejecuta una inspección completa (`run_full_inspection`) del dispositivo seleccionado, muestra indicador de progreso y guarda automáticamente el resultado en `reports/` (formato JSON + opcional Markdown, sanitizado por defecto sin PII) junto con un registro en el historial de análisis.
- **Historial de Análisis (lista de análisis guardados):**
  - Lista cronológica de todos los análisis guardados (fecha/hora, modelo/serial sanitizado, resumen rápido: RAM usada, batería, # apps, # alertas de anuncios, # sugerencias de optimización).
  - Al hacer clic en cualquier análisis del historial, se abre su **vista detallada** (hardware, batería, RAM/ZRAM, almacenamiento, procesos top, anuncios detectados y sugerencias de ese momento).
  - Opción para eliminar un análisis antiguo del historial o exportar/descargar su reporte Markdown/JSON.

---

## 4. Endpoints Backend sugeridos

- `GET /api/optimizer/suggestions?serial=<SERIAL>`: devuelve las sugerencias estructuradas de optimización (apps recomendadas para deshabilitar/desinstalar con motivo, confianza y rollback).
- `POST /api/actions/batch`: ejecuta una lista confirmada (`confirmed: true`) de acciones aprobadas desde el modal de "Optimizar todo", validando siempre `policies.py` y registrando cada operación en `logs/operations.jsonl`.
- `POST /api/analyses/run`: ejecuta el análisis completo del dispositivo seleccionado y lo guarda en el historial (`reports/`).
- `GET /api/analyses`: lista el historial de análisis guardados (metadatos + resumen).
- `GET /api/analyses/{analysis_id}`: devuelve el detalle completo de un análisis guardado.

---

## 5. Reglas de seguridad y pruebas

- Mantener **100% sin root**, sanitización PII por defecto, token local de sesión en `127.0.0.1` y bloqueo estricto de paquetes críticos (`policies.py`).
- Agregar pruebas unitarias con mocks de ADB para el generador de sugerencias, la ejecución en lote (`/api/actions/batch`), el bloqueo de paquetes críticos en lote y los endpoints de `/api/analyses`.

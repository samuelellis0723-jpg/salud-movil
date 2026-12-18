# SaludMovil (núcleo CLI `redmi-ai`)

> **Diseño v1 del Cockpit Web Local:** Consulta la especificación completa acordada en [docs/superpowers/specs/2026-12-18-saludmovil-web-cockpit-design.md](docs/superpowers/specs/2026-12-18-saludmovil-web-cockpit-design.md).

## 1. Visión del proyecto

**SaludMovil** es un entorno de administración, diagnóstico y optimización inteligente para dispositivos Android, controlado desde una computadora con Linux Mint (construido sobre el núcleo modular CLI `redmi-ai`).

Cuenta con dos superficies sobre el mismo motor Python + ADB (100% sin root por defecto):
1. **CLI modular (`redmi-ai` / `python3 -m redmi_ai`):** operativa hoy para diagnóstico de solo lectura, investigación de publicidad y acciones reversibles confirmadas en terminal.
2. **Cockpit Web Local (`python3 -m saludmovil ui` / `python3 -m redmi_ai ui`):** interfaz visual en `127.0.0.1` con token de sesión, detección automática por USB, dashboard de rendimiento (batería, RAM/ZRAM, CPU) en vivo, optimizador con clics (deshabilitar, revocar permisos y desinstalar apps de usuario o de sistema no críticas con modal de confirmación y rollback), vigilante de anuncios en vivo, instalador de APKs/GitHub Releases, ADB por Wi-Fi, botón `scrcpy` y una **mini terminal PTY integrada** (`xterm.js`) para abrir `Bash`, `opencode`, `codex`, `claude` o `agy`.

El objetivo es poder administrar, analizar, diagnosticar, optimizar y personalizar el teléfono mediante instrucciones en lenguaje natural, utilizando Codex CLI, agy, claude, opencode, entre otros, como agente de programación y herramientas como ADB para comunicarse con Android.

El proyecto busca proporcionar una experiencia similar a administrar un sistema Linux desde una terminal, pero adaptada a las restricciones y mecanismos de seguridad de Android.

### Objetivo principal

Poder escribir instrucciones como:

- Analiza las aplicaciones instaladas en mi teléfono.
- Identifica qué servicios consumen más recursos.
- Investiga qué está generando anuncios y notificaciones publicitarias.
- Identifica aplicaciones innecesarias o sospechosas.
- Analiza el almacenamiento y detecta archivos innecesarios.
- Revisa los permisos concedidos a las aplicaciones.
- Deshabilita una aplicación que ya haya aprobado.
- Genera un informe del estado general del dispositivo.
- Recomienda optimizaciones sin modificar nada automáticamente.
- Elimina esta aplicación.

El agente deberá analizar primero, explicar sus hallazgos y solicitar autorización antes de ejecutar modificaciones.

---

## 2. Arquitectura general

El proyecto funcionará desde Linux Mint. El teléfono será administrado mediante una conexión USB y ADB.

```text
┌──────────────────────────────────────────────┐
│                  USUARIO                     │
│       Instrucciones en lenguaje natural      │
└──────────────────────┬───────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────┐
│                Opencode                      │
│          Agente de programación              │
│                                              │
│  Interpreta instrucciones, planifica y       │
│  coordina las herramientas disponibles.      │
└──────────────────────┬───────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────┐
│                 Dispositivo                  │
│                                              │
│  Diagnóstico | Aplicaciones | Permisos       │
│  Almacenamiento | Procesos | Configuración   │
│  Informes | Registro de operaciones          │
└──────────────────────┬───────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────┐
│                  ADB                         │
│        Android Debug Bridge                  │
│                                              │
│       Comunicación USB autorizada            │
└──────────────────────┬───────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────┐
│             XIAOMI REDMI 13C                 │
│                                              │
│              HyperOS / Android               │
│                                              │
│ Aplicaciones | Servicios | Permisos          │
│ Archivos | Configuración | Recursos          │
└──────────────────────────────────────────────┘
```

**Principio fundamental:** El agente se ejecuta en Linux Mint y utiliza REDMI-AI y ADB para interactuar con el teléfono. No necesita ejecutarse directamente en Android.

---

## 3. Especificaciones del dispositivo objetivo

| Componente | Especificación |
|---|---|
| Modelo | Xiaomi Redmi 13C |
| Modelo técnico | 23100RN82L |
| Procesador | MediaTek Helio G85 |
| Memoria RAM | 8 GB |
| Sistema | Android 14 |
| Capa de personalización | HyperOS |
| Versión | 1.0.3.0.UGPMIXM |
| Conexión inicial | USB |
| Comunicación | ADB |

La compatibilidad de las funciones se comprobará directamente en el dispositivo. No se asumirá que todas las funciones están disponibles en esta versión de HyperOS.

### Compatibilidad ADB verificada en dispositivo real

Validación en vivo ejecutada desde Linux Mint (`adb 1.0.41` / `34.0.4-debian`) sobre Xiaomi Redmi 13C (`23100RN82L`, nombre clave `gale`, hardware `mt6768`, Android 14 / SDK 34, compilación reportada por `ro.mi.os.version.name` como `V816.0.3.0.UGPMIXM` — equivalente interno a HyperOS `1.0.3.0.UGPMIXM`, ~7745 MB de RAM total):

- **Capacidades ADB disponibles (`true`):**
  - `pm list packages` (`-s`, `-3`, `-d`): operativo (449 paquetes detectados: 339 de sistema, 110 de usuario, 3 deshabilitados).
  - `dumpsys package`, `dumpsys battery`, `dumpsys meminfo`, `top -n 1 -b`, `getprop`, `/proc/meminfo` y `df -k /data /storage/emulated`: operativos sin restricciones.
  - `appops query-op SYSTEM_ALERT_WINDOW allow` y `settings get secure enabled_accessibility_services`: operativos.
  - `dumpsys notification`: operativo para conteo por paquete (sin retener ni exponer texto/títulos de notificaciones).
- **Limitaciones y valores `unavailable` observados:**
  - `settings get secure msa_switch` y `settings get secure limit_ad_tracking`: devuelven `null` (`unavailable`) en esta compilación de HyperOS (`global.personalized_ad_enabled` devolvió `3` y `global.ad_aaid` devolvió identificador enmascarado).
  - `du -sk /sdcard/*` y `find -H /sdcard -type f -size +50M`: exceden el timeout por defecto de `15.0s` cuando el almacenamiento FUSE contiene un volumen elevado de datos (~155 GB usados), degradando de forma controlada a `unavailable` sin interrumpir el resto del informe.

---

## 4. Funcionalidades principales

### 4.1. Diagnóstico del sistema

El agente podrá recopilar información sobre:

- Modelo y versión del sistema operativo.
- Información del hardware.
- Memoria RAM disponible y utilizada.
- Espacio de almacenamiento.
- Estado de la batería.
- Aplicaciones instaladas.
- Servicios y procesos visibles mediante las herramientas disponibles.
- Estado de la conexión ADB.
- Información relevante de configuración.

**Resultado esperado:** un informe técnico del estado del teléfono.

### 4.2. Administración de aplicaciones

El sistema deberá permitir:

- Enumerar aplicaciones instaladas.
- Identificar paquetes y nombres de aplicaciones.
- Diferenciar aplicaciones del sistema y aplicaciones instaladas por el usuario cuando sea posible.
- Consultar información disponible sobre cada paquete.
- Detectar aplicaciones potencialmente innecesarias.
- Identificar aplicaciones que puedan estar relacionadas con publicidad.
- Deshabilitar aplicaciones compatibles, previa autorización.
- Restaurar aplicaciones previamente deshabilitadas cuando sea posible.

No se eliminarán paquetes del sistema automáticamente.

### 4.3. Diagnóstico y control de publicidad

Una de las prioridades del proyecto será investigar los anuncios que aparecen en el dispositivo.

El agente deberá investigar posibles fuentes:

- Aplicaciones Xiaomi.
- Notificaciones publicitarias.
- Aplicaciones de terceros.
- Aplicaciones con permisos para mostrarse sobre otras aplicaciones.
- Servicios en segundo plano.
- Aplicaciones con actividad sospechosa.
- Configuraciones relacionadas con recomendaciones y publicidad.

El sistema deberá generar un informe que incluya:

1. Posible origen del anuncio.
2. Aplicación o servicio relacionado.
3. Evidencia disponible.
4. Nivel de confianza del diagnóstico.
5. Acción recomendada.
6. Riesgos de aplicar dicha acción.

No se afirmará que una aplicación genera anuncios sin evidencia suficiente.

### 4.4. Administración de permisos

El agente podrá inspeccionar los permisos disponibles mediante ADB y otras herramientas compatibles.

Entre ellos:

- Cámara.
- Micrófono.
- Ubicación.
- Contactos.
- Archivos y almacenamiento.
- Notificaciones.
- Ejecución en segundo plano.
- Acceso a ventanas superpuestas.
- Accesibilidad.

Las modificaciones de permisos requerirán autorización y deberán considerar las restricciones de Android.

### 4.5. Optimización del dispositivo

El sistema deberá analizar:

- Aplicaciones innecesarias.
- Consumo de memoria.
- Aplicaciones con actividad en segundo plano.
- Almacenamiento ocupado.
- Archivos temporales accesibles.
- Servicios que puedan afectar el rendimiento.
- Configuraciones que puedan optimizarse.

Las recomendaciones deberán priorizar seguridad, estabilidad y reversibilidad.

### 4.6. Administración de archivos

Se contemplan funciones para:

- Explorar directorios accesibles.
- Analizar el espacio ocupado.
- Identificar archivos duplicados.
- Detectar archivos grandes.
- Generar informes de almacenamiento.
- Proponer limpieza de archivos.

La eliminación de archivos requerirá aprobación explícita.

### 4.7. Automatización

En fases posteriores, el proyecto podrá incorporar automatizaciones para:

- Ejecutar diagnósticos periódicos.
- Generar informes.
- Comprobar cambios en aplicaciones instaladas.
- Detectar variaciones de consumo.
- Aplicar configuraciones previamente aprobadas.
- Ejecutar rutinas de mantenimiento.

Las automatizaciones deberán respetar las mismas reglas de autorización que las operaciones manuales.

---

## 5. Inteligencia artificial

REDMI-AI tendrá una arquitectura preparada para trabajar con dos modalidades de IA.

### IA externa

Permitirá utilizar modelos disponibles mediante servicios externos para:

- Interpretar instrucciones.
- Analizar resultados.
- Explicar problemas.
- Elaborar planes de acción.
- Generar documentación.

No se enviarán datos personales, archivos privados ni registros sensibles a servicios externos sin autorización.

### IA local

Se estudiará la integración de modelos locales mediante herramientas como `llama.cpp`.

Sus posibles funciones:

- Interpretar instrucciones básicas.
- Analizar informes.
- Clasificar aplicaciones.
- Recomendar optimizaciones.
- Trabajar sin conexión a Internet.

La selección del modelo dependerá de los recursos disponibles y del rendimiento real del equipo.

---

## 6. Herramientas y tecnologías

| Herramienta | Función |
|---|---|
| Linux Mint | Sistema principal de administración |
| Codex CLI / opencode / agy / claude | Agente que interpreta y ejecuta tareas |
| ADB | Comunicación con Android |
| Python | Lógica de automatización y diagnóstico |
| Bash | Ejecución de operaciones del sistema |
| Git | Control del código local, si se incorpora al flujo |
| Shizuku | Acceso a determinadas APIs privilegiadas compatibles |
| Termux | Terminal y entorno Linux directamente en Android, en una fase posterior |
| llama.cpp | Ejecución de modelos de IA locales |

La integración de cada herramienta se evaluará antes de incorporarla al proyecto.

---

## 7. Arquitectura del código

Se propone una estructura modular:

```text
REDMI-AI/
│
├── README.md
├── requirements.txt
├── .env.example
│
├── agent/
│   ├── assistant.py
│   ├── planner.py
│   ├── executor.py
│   └── approval.py
│
├── android/
│   ├── device.py
│   ├── packages.py
│   ├── permissions.py
│   ├── diagnostics.py
│   ├── storage.py
│   ├── processes.py
│   └── settings.py
│
├── commands/
│   ├── inspection.py
│   ├── optimization.py
│   ├── applications.py
│   └── maintenance.py
│
├── ai/
│   ├── providers/
│   ├── local/
│   └── prompts/
│
├── security/
│   ├── permissions.py
│   ├── validation.py
│   └── policies.py
│
├── reports/
│
├── logs/
│
└── tests/
```

### Responsabilidad de los módulos

- `agent/`: interpreta, planifica y coordina las operaciones.
- `android/`: contiene las funciones de comunicación y consulta del dispositivo.
- `commands/`: agrupa las operaciones disponibles.
- `ai/`: administra los proveedores de inteligencia artificial.
- `security/`: valida las operaciones y aplica las reglas de seguridad.
- `reports/`: almacena los informes.
- `logs/`: registra las operaciones realizadas.
- `tests/`: contiene pruebas del sistema.

La arquitectura deberá mantener separadas la interpretación de instrucciones, la planificación y la ejecución de comandos.

---

## 8. Sistema de seguridad y autorización

Este apartado es obligatorio para el proyecto.

### Niveles de operación

**Nivel 1 — Consulta**

Operaciones de lectura que no modifican el dispositivo.

Ejemplos:
- Consultar aplicaciones.
- Obtener información del hardware.
- Revisar permisos.
- Analizar almacenamiento.

**Nivel 2 — Diagnóstico**

El agente analiza los resultados y genera recomendaciones.

No modifica el dispositivo.

**Nivel 3 — Modificación autorizada**

El agente presenta:

- Qué va a modificar.
- Por qué lo recomienda.
- Qué aplicación o configuración será afectada.
- Qué riesgos existen.
- Cómo revertir el cambio, si es posible.

Solo ejecutará la operación después de recibir aprobación explícita.

**Nivel 4 — Operaciones avanzadas**

Operaciones que requieren permisos especiales, Shizuku, root o modificaciones del sistema.

Estarán bloqueadas por defecto y requerirán evaluación técnica independiente.

### Reglas obligatorias

1. No ejecutar comandos destructivos automáticamente.
2. No eliminar aplicaciones del sistema sin evaluación.
3. No modificar particiones ni firmware.
4. No desbloquear el bootloader automáticamente.
5. No instalar root automáticamente.
6. Registrar las operaciones realizadas.
7. Validar los comandos antes de ejecutarlos.
8. Solicitar autorización para cada modificación.
9. Priorizar cambios reversibles.
10. No inventar resultados ni capacidades del dispositivo.

---

## 9. Niveles de acceso a Android

El proyecto avanzará progresivamente.

| Nivel | Tecnología | Alcance |
|---|---|---|
| 1 | ADB | Consultas y operaciones permitidas por Android |
| 2 | ADB + herramientas adicionales | Mayor capacidad de diagnóstico y automatización |
| 3 | Shizuku | Acceso a determinadas APIs privilegiadas compatibles |
| 4 | Root / Magisk | Acceso administrativo ampliado |
| 5 | ROM personalizada | Control más profundo del sistema operativo |

No todos los niveles son necesarios para cumplir los objetivos iniciales.

**Importante:** ADB, Shizuku y root no proporcionan exactamente los mismos permisos. Algunas operaciones seguirán siendo imposibles o dependerán de la versión del sistema, el fabricante y las restricciones de Android.

---

## 10. Fases de desarrollo

### Fase 1 — Conexión y reconocimiento

Objetivo: establecer una conexión segura entre Linux Mint y el Redmi 13C.

Tareas:
- Instalar y verificar ADB.
- Activar depuración USB.
- Autorizar la computadora.
- Detectar el dispositivo.
- Obtener información básica.
- Comprobar qué operaciones permite la versión de Android.

**Criterio de finalización:** Linux Mint puede comunicarse con el teléfono y obtener información básica sin modificarlo.

### Fase 2 — Diagnóstico completo

Objetivo: construir el módulo de inspección.

Tareas:
- Inventario de aplicaciones.
- Información del sistema.
- Análisis de almacenamiento.
- Inspección de permisos.
- Información de procesos y recursos disponibles.
- Generación de informes.

**Criterio de finalización:** REDMI-AI genera un informe técnico reproducible del dispositivo.

### Fase 3 — Investigación de publicidad

Objetivo: identificar el origen de los anuncios.

Tareas:
- Analizar aplicaciones.
- Inspeccionar notificaciones.
- Investigar permisos de superposición.
- Revisar servicios y configuraciones.
- Relacionar evidencias.
- Elaborar recomendaciones.

**Criterio de finalización:** el sistema presenta posibles fuentes de publicidad con evidencias y acciones recomendadas.

### Fase 4 — Agente inteligente

Objetivo: permitir la administración mediante lenguaje natural.

Tareas:
- Integrar Codex CLI.
- Definir herramientas disponibles.
- Implementar planificación.
- Validar instrucciones.
- Incorporar autorización.
- Registrar resultados.

**Criterio de finalización:** el usuario puede solicitar diagnósticos y operaciones compatibles mediante instrucciones en lenguaje natural.

### Fase 5 — Administración y optimización

Objetivo: permitir modificaciones controladas.

Tareas:
- Administración de aplicaciones.
- Gestión de permisos compatibles.
- Optimización.
- Limpieza de archivos autorizada.
- Restauración de cambios cuando sea posible.

**Criterio de finalización:** el agente puede realizar operaciones aprobadas y verificar sus resultados.

### Fase 6 — Acceso avanzado

Objetivo: ampliar el control sobre Android.

Tareas:
- Evaluar Shizuku.
- Investigar limitaciones de HyperOS.
- Evaluar root con Magisk.
- Investigar ROM personalizadas compatibles.
- Evaluar riesgos y beneficios.

**Criterio de finalización:** decisión documentada sobre qué nivel de acceso avanzado aporta valor y es viable para el dispositivo.

### Fase 7 — IA local y automatización

Objetivo: incorporar capacidades inteligentes independientes de servicios externos.

Tareas:
- Evaluar modelos locales.
- Integrar llama.cpp si resulta viable.
- Crear rutinas de diagnóstico.
- Automatizar informes.
- Implementar monitoreo autorizado.

**Criterio de finalización:** REDMI-AI dispone de funciones locales y automatizaciones controladas.

---

## 11. Requisitos no funcionales

### Seguridad
- Autorización explícita.
- Validación de operaciones.
- Registro de cambios.
- Protección de datos.
- Separación entre diagnóstico y ejecución.

### Modularidad
- Componentes independientes.
- Código reutilizable.
- Funciones específicas por módulo.
- Facilidad para incorporar nuevas herramientas.

### Mantenibilidad
- Documentación técnica.
- Registro de errores.
- Pruebas.
- Configuración centralizada.

### Transparencia
- Mostrar qué se está consultando.
- Explicar qué se va a modificar.
- Mostrar los resultados reales.
- Informar cuando una operación no sea compatible.

### Reversibilidad
- Priorizar deshabilitar antes que desinstalar.
- Registrar el estado anterior.
- Incorporar procedimientos de restauración cuando sean técnicamente posibles.

---

## 12. Fuera del alcance inicial

Durante las primeras fases NO se realizará:

- Root del dispositivo.
- Desbloqueo del bootloader.
- Instalación de ROM personalizada.
- Flasheo de firmware.
- Eliminación masiva de aplicaciones.
- Modificación automática de particiones.
- Automatización con permisos ilimitados.

Estas posibilidades se estudiarán cuando exista un diagnóstico completo y una justificación técnica.

---

## 13. Recursos técnicos de referencia

- ADB: https://developer.android.com/tools/adb
- Termux: https://github.com/termux/termux-app
- Shizuku: https://github.com/RikkaApps/Shizuku
- Documentación de Shizuku: https://shizuku.rikka.app/
- Magisk: https://github.com/topjohnwu/Magisk
- Universal Android Debloater Next Generation: https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation
- llama.cpp: https://github.com/ggml-org/llama.cpp
- OpenDuet (referencia para agente proactivo, UI visual y aprobaciones Human-in-the-Loop): https://github.com/CopilotKit/OpenDuet
- Hermit (referencia para agente local-first en Android, arquitectura teléfono↔PC "Boost", registro verificable y tareas nocturnas acotadas): https://github.com/DojoCodingLabs/hermit

La compatibilidad de cada herramienta deberá verificarse antes de utilizarla.

---

## 14. Primer objetivo funcional (MVP)

La primera versión de REDMI-AI deberá cumplir únicamente estas funciones:

1. Detectar el Redmi 13C conectado.
2. Obtener información del dispositivo.
3. Listar aplicaciones instaladas.
4. Consultar información disponible sobre permisos.
5. Analizar almacenamiento.
6. Identificar posibles fuentes de publicidad.
7. Generar informes en Markdown.
8. Permitir que Codex CLI interprete los informes y proponga acciones.
9. Solicitar autorización antes de cualquier modificación.

**Condición del MVP:** todas las operaciones iniciales serán de solo lectura.

---

## 15. Definición de éxito

REDMI-AI se considerará funcional cuando pueda administrar el Redmi 13C desde Linux Mint mediante instrucciones en lenguaje natural, consultar información real del dispositivo, diagnosticar problemas, proponer soluciones y ejecutar modificaciones autorizadas verificando sus resultados.

La meta final es construir un entorno de administración Android extensible, inteligente y seguro, con un nivel de control progresivo y documentado.

**Principio de desarrollo: primero comprender el dispositivo, después administrarlo y finalmente ampliar sus privilegios.**

---

## 16. Visión futura: compatibilidad multidispositivo

Aunque el desarrollo inicial, las pruebas y el MVP están centrados en el **Xiaomi Redmi 13C (HyperOS / Android 14)**, la arquitectura de REDMI-AI está pensada para poder evolucionar hacia un entorno compatible con cualquier dispositivo Android.

Para lograrlo en fases futuras, se contemplan los siguientes lineamientos:

- **Detección dinámica de capacidades:** en lugar de asumir rutas, paquetes o comandos exclusivos de HyperOS/MIUI, el módulo `android/` deberá detectar fabricante, versión de Android, capa de personalización y comandos soportados por ADB en cada dispositivo conectado.
- **Perfiles por fabricante y capa:** separar las reglas específicas (por ejemplo, paquetes de publicidad o telemetría propios de Xiaomi/HyperOS, Samsung One UI, Motorola, Pixel, etc.) en perfiles o configuraciones independientes.
- **Selección de dispositivo objetivo:** soporte para múltiples dispositivos conectados por ADB (`adb -s <serial>`), permitiendo administrar más de un teléfono desde la misma instalación en Linux Mint.
- **Abstracción de operaciones:** mantener una interfaz común en `commands/` y `android/` para que las instrucciones en lenguaje natural funcionen de manera uniforme sin importar la marca o modelo del dispositivo.

---

## 17. Decisiones de diseño acordadas para el desarrollo

Las siguientes definiciones guían la implementación por fases del proyecto:

- **Arquitectura híbrida:** iniciar como una **CLI en Python (`redmi-ai`) + archivo `AGENTS.md`** para que agentes externos (Codex CLI, Opencode, Claude, agy) y el uso directo en terminal operen las herramientas. Los módulos `agent/` y `ai/` propios quedan preparados para fases posteriores (IA local/offline).
- **Stack técnico ligero:** Python 3.12 con librería estándar para el núcleo, `pytest` opcional en entorno virtual y `android-tools-adb` instalado en Linux Mint.
- **Autorización humana estricta:** toda operación de modificación exigirá **confirmación manual interactiva del humano en terminal**, respaldada por `security/policies.py` (bloqueo de paquetes críticos del sistema) y registro con comando de reversión en `logs/`.
- **Privacidad y sanitización por defecto:** las salidas estándar ocultarán automáticamente contenido de notificaciones, cuentas/correos, IMEI/número de serie completo y nombres de archivos privados. Se habilitará una bandera explícita (`--include-sensitive`) únicamente cuando el usuario lo solicite.
- **Investigación de publicidad en dos modos:** análisis multi-señal pasivo vía ADB (paquetes Xiaomi/terceros, permisos de superposición/accesibilidad, canales de notificación, servicios y ajustes del sistema) más un **modo opcional de vigilancia en vivo** (`logcat` / ventana en primer plano) para identificar exactamente qué aplicación dispara un anuncio.
- **Estrategia de pruebas híbrida:** validación real conectando el Redmi 13C por USB desde la Fase 1, acompañada de pruebas unitarias con salidas simuladas (`mocks`/fixtures) para desarrollar sin depender siempre del cable USB y facilitar la compatibilidad multidispositivo.
- **Interfaz visual (post-MVP):** al mantener los módulos desacoplados de la terminal, se podrá añadir posteriormente una interfaz visual más amigable sin reescribir la lógica central.

---

## 18. Visión futura (post-MVP): IA local en el móvil y referencias

Una vez completado el MVP y estabilizado el control desde Linux Mint, se contempla incorporar un componente de **IA local ejecutándose en el propio teléfono** (y coordinado con la PC). Para esta etapa se toman como referencia dos repositorios clave:

### Referencias y patrones a adoptar

1. **Hermit (`DojoCodingLabs/hermit`) — Agente local-first en Android:**
   - **Privacidad local-first:** procesamiento de datos personales y contexto directamente en el dispositivo sin enviar información privada a terceros.
   - **Patrón "Boost Companion" (Teléfono ↔ PC):** ideal para las limitaciones de hardware del Redmi 13C (MediaTek Helio G85 / 8 GB RAM). El teléfono puede ejecutar tareas ligeras o modelos pequeños en local y delegar análisis pesados o modelos más grandes a Linux Mint cuando estén emparejados.
   - **Tareas en segundo plano acotadas ("Night Shift"):** diagnósticos pasivos de solo lectura o preparación de resúmenes mientras el teléfono carga, manteniendo bloqueadas cualquier acción destructiva o modificación sin el usuario presente.
   - **Registro de actividad verificable:** bitácora de auditoría encadenada/firmada para poder comprobar cada acción registrada.

2. **OpenDuet (`CopilotKit/OpenDuet`) — Agente proactivo e interfaz Human-in-the-Loop:**
   - **Interfaz visual de aprobación (Human-in-the-Loop):** pausar antes de cualquier operación sensible y presentar de forma clara y visual qué cambia, riesgos y confirmación manual (base para la futura interfaz visual de REDMI-AI).
   - **Resúmenes proactivos:** informes periódicos del estado del dispositivo (almacenamiento, batería, apps nuevas, alertas de publicidad) sin ejecutar cambios automáticos.
   - **Desacoplamiento UI / Agente:** arquitectura preparada para consumir el mismo motor desde terminal, interfaz web/escritorio o móvil.


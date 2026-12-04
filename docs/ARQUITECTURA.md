# Arquitectura Técnica — WebTraceForensics

Este documento describe el diseño modular, la preservación forense de cadena de custodia y la integración de herramientas existentes en **WebTraceForensics**.

---

## 1. Diseño Modular del Paquete

```text
webtrace_forensics/
├── main.py                      # Arranque GUI (PySide6) o CLI (--cli)
├── models.py                    # Dataclasses del dominio forense (CaseInfo -> AnalysisResult)
├── core/
│   ├── case_manager.py          # Etapa 1: validación y persistencia JSON de casos
│   ├── integrity.py             # Etapa 3: hashing en streaming (1 MiB) MD5 / SHA-1 / SHA-256
│   ├── tsk_adapter.py           # Integración con The Sleuth Kit (mmls, fsstat, fls, icat, ewfinfo)
│   ├── adb_adapter.py           # Integración con Android Debug Bridge (adb)
│   ├── evidence_id.py           # Etapa 2: enrutamiento de adquisición en solo lectura
│   └── pipeline.py              # Orquestador completo Etapas 1–6
├── analyzers/
│   ├── timestamps.py            # Conversión precisa WebKit (1601) y Mozilla PRTime (1970) -> UTC
│   ├── search_extractor.py      # Extracción de consultas desde URLs de 12 buscadores
│   ├── browser_parser.py        # Motor dual: SQLite immutable RO + pyhindsight AnalysisSession
│   ├── analytics.py             # Agregaciones por dominio, hora, día, navegador y cronología unificada
│   └── findings.py              # Motor heurístico H-001..H-006 + conclusiones técnicas
├── reporting/
│   ├── charts.py                # Gráficas thread-safe (Figure / FigureCanvasAgg)
│   ├── html_report.py           # Plantilla Jinja2 con las 10 secciones obligatorias e imágenes Base64
│   └── pdf_report.py            # Exportación PDF vía WeasyPrint (respaldo automático con ReportLab)
└── gui/
    ├── theme.py                 # Hojas QSS (Modo Oscuro / Modo Claro)
    └── main_window.py           # Interfaz de 6 etapas + QThread worker + vista previa HTML
```

---

## 2. Flujo Forense de 6 Etapas y Cadena de Custodia

1. **Etapa 1 — Gestión del Caso (`case_manager.py`):**
   - Valida campos obligatorios (`case_number`, `case_name`, `investigator`, `analysis_date`, `evidence_type`) y serializa expedientes en JSON.
2. **Etapa 2 — Identificación y Adquisición No Destructiva (`evidence_id.py`, `tsk_adapter.py`, `adb_adapter.py`):**
   - **Imágenes de disco:** nunca se monta el volumen original. `mmls` identifica particiones, `fsstat -o <offset>` determina el sistema de archivos, `fls -r -p -o <offset>` localiza perfiles/artefactos web y `icat -o <offset> <imagen> <inodo>` extrae cada base de datos por inodo hacia un directorio temporal de trabajo.
   - **Carpetas / SQLite:** copia los archivos de interés (`History`, `Cookies`, `Web Data`, `Bookmarks`, `Preferences`, `Local State`, `places.sqlite`, `cookies.sqlite`, `formhistory.sqlite`, `favicons.sqlite`) hacia la carpeta temporal de trabajo sin tocar los originales.
   - **Android ADB:** inspecciona `getprop`, `df`, `pm list packages` y ejecuta adquisición lógica read-only documentando límites de sandbox cuando el dispositivo no posee privilegios root.
3. **Etapa 3 — Integridad Criptográfica (`integrity.py`):**
   - Calcula **MD5**, **SHA-1** y **SHA-256** por bloques de `1 MiB` para la fuente original antes de extraer y para cada artefacto copiado al espacio temporal, validando igualdad (`verified = True/False`).
4. **Etapa 4 — Motor Dual de Análisis Web (`browser_parser.py`, `timestamps.py`, `search_extractor.py`, `analytics.py`):**
   - **Lectura SQLite inmutable:** abre bases copiadas usando `file:<ruta>?mode=ro&immutable=1` para prevenir escrituras o locks WAL accidentales sobre la copia.
   - **Normalización temporal:** convierte timestamps **WebKit** (microsegundos desde `1601-01-01 UTC`) y **Mozilla PRTime** (microsegundos desde `1970-01-01 UTC`) a tiempo uniforme `UTC` con ordenamiento por microsegundo (`epoch_us`).
   - **Enriquecimiento con `pyhindsight`:** invoca `pyhindsight.analysis.AnalysisSession` sobre las carpetas de perfil extraídas para complementar artefactos (p. ej. preferencias o registros adicionales), deduplicando URLs, búsquedas, descargas y cookies para evitar duplicidad en estadísticas y tablas.
5. **Etapa 5 — Reglas Heurísticas (`findings.py`):**
   - **H-001 (ALTA):** Descargas marcadas como peligrosas o con extensiones ejecutables/script de riesgo (`.exe`, `.ps1`, `.bat`, `.apk`, `.dll`, etc.).
   - **H-002 (ALTA):** Búsquedas coincidentes con indicadores anti-forense/ofensivos por defecto o palabras clave personalizadas del caso.
   - **H-003 (ALTA):** **Posible Anti-Forense / Borrado Selectivo**: cookies `HttpOnly` o de autenticación/sesión cuyos dominios no aparecen en el historial de visitas conservado.
   - **H-004 (MEDIA):** Interacción con servicios efímeros, túneles, repositorios raw o compartición rápida (`pastebin.com`, `mega.nz`, `transfer.sh`, `raw.githubusercontent.com`, `proton.me`, `ngrok`, etc.).
   - **H-005 (MEDIA):** Concentración significativa de eventos web en horario de madrugada (`00:00–05:59 UTC`).
   - **H-006 (BAJA):** Navegación directa hacia direcciones IP literales o rutas `file://`.
6. **Etapa 6 — Gráficos e Informes (`charts.py`, `html_report.py`, `pdf_report.py`):**
   - Renderiza figuras con `matplotlib.figure.Figure` + `FigureCanvasAgg` (seguro en hilos secundarios).
   - Exporta un HTML autocontenido (Jinja2 + gráficos Base64) y un PDF imprimible (WeasyPrint, con respaldo automático a ReportLab) estructurado exactamente en las **10 secciones periciales**.

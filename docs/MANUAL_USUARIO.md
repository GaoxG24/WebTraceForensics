# Manual de Usuario — WebTraceForensics

**WebTraceForensics** guía al perito o investigador digital a través de **6 etapas secuenciales** que automatizan desde la apertura de la evidencia hasta la exportación del informe técnico en HTML y PDF con **10 secciones obligatorias**.

---

## Visión General de la Interfaz

- **Barra superior:**
  - **Cargar Evidencia de Prueba:** rellena automáticamente los datos del caso de ejemplo (`CASO-2026-004`) y selecciona la imagen forense de disco `sample_evidence/disk_images/caso_corporativo_004.img` (o los perfiles de muestra si la imagen aún no existiera).
  - **Ejecutar Análisis Forense:** lanza el pipeline completo de análisis en un hilo en segundo plano (`QThread`) sin bloquear la interfaz.
  - **Modo Oscuro / Modo Claro:** alterna en vivo la paleta visual de la aplicación y redibuja los gráficos embebidos.
- **Panel izquierdo:** navegación rápida entre las **Etapas 1 a 6** e indicador de estado de las herramientas integradas (`pyhindsight`, `SQLite RO`, `The Sleuth Kit`, `ADB Android`).

---

## Etapa 1: Gestión del Caso

![Etapa 1 - Gestión del Caso](screenshots/01_gestion_caso.png)

Completa los **campos obligatorios** (`*`):
1. **Número de caso** (p. ej., `CASO-2026-004`).
2. **Nombre del caso**.
3. **Investigador responsable**.
4. **Fecha del análisis** (generada automáticamente en UTC, editable).
5. **Tipo de evidencia** (Imagen forense de disco, Carpeta de perfiles o Dispositivo móvil Android).
6. **Descripción del caso** y **Observaciones**.
7. **Palabras clave alerta (coma):** términos personalizados que se sumarán al diccionario heurístico del análisis de búsquedas (p. ej., `exfiltrar, borrar historial, payload, pastebin, transfer.sh`).

- Usa **Guardar Caso (.json)** y **Cargar Caso (.json)** para reutilizar o archivar expedientes.

---

## Etapa 2: Selección e Identificación de la Evidencia

![Etapa 2 - Evidencia y Adquisición](screenshots/02_identificacion_evidencia.png)

Selecciona una de las **3 modalidades de adquisición en solo lectura**:

1. **Imagen Forense de Disco (`.img`, `.dd`, `.raw`, `.E01`):**
   - Pulsa **Elegir Imagen...** y selecciona la imagen cruda o EWF.
   - Internamente se ejecutan `mmls`, `fsstat`, `fls -r -p` e `icat` (de **The Sleuth Kit**) sin montar ni escribir en la imagen original.
2. **Carpeta de Perfiles / Bases SQLite:**
   - Pulsa **Elegir Carpeta...** para analizar perfiles locales exportados de **Chrome**, **Microsoft Edge**, **Brave**, **Opera** o **Mozilla Firefox**.
   - Se copian temporalmente los artefactos a un espacio de trabajo aislado y se abren con URI SQLite inmutable (`?mode=ro&immutable=1`).
3. **Dispositivo Android conectado vía USB (ADB):**
   - Pulsa **Detectar Dispositivos ADB** para listar terminales conectados.
   - Extrae marca, modelo, número de serie, versión de Android/SDK, particiones y paquetes de navegadores instalados, además de intentar adquisición lógica si los permisos del dispositivo lo permiten.

Al terminar el análisis, la parte inferior muestra los **metadatos identificados** (sistema de archivos, particiones, sistema operativo, usuarios y navegadores) junto con la tabla de artefactos extraídos e inodos.

---

## Etapa 3: Verificación de Integridad (Hashes)

![Etapa 3 - Integridad Criptográfica](screenshots/03_integridad_hashes.png)

Muestra el cálculo triple (**MD5**, **SHA-1** y **SHA-256**) sobre:
- La imagen o archivos fuente originales **antes del procesamiento**.
- Cada copia de trabajo extraída **después de la copia**.
- Columna de estado **Verificado / Discrepancia** que confirma bit a bit que los artefactos de trabajo coinciden con el origen.
- Botón **Exportar Hashes (.json)** para anexar el manifiesto criptográfico a la cadena de custodia.

---

## Etapa 4: Análisis Especializado Web y Cronología

![Etapa 4 - Cronología Unificada](screenshots/04_cronologia_navegacion.png)

En la cabecera se muestran 5 tarjetas KPI (**Visitas**, **Dominios Únicos**, **Búsquedas**, **Descargas** y **Cookies**), acompañadas de una barra de **Filtro de texto en tiempo real** y un **Selector por navegador**.

Cuenta con **6 subpestañas especializadas**:
1. **Cronología Unificada:** integra visitas, búsquedas y descargas ordenadas por marca temporal UTC con etiquetas de riesgo (`Normal`, `Consulta`, `Horario atípico`, `Riesgo`).
2. **Historial de Navegación:** URLs completas, título, dominio, cantidad de visitas, entradas escritas manualmente (`typed_count`), tipo de transición (`link`, `typed`, `reload`, etc.) y motor origen (`SQLite Chromium`, `SQLite Firefox places.sqlite`, `pyhindsight`).
3. **Búsquedas:** consultas extraídas desde parámetros de 12 buscadores (`Google`, `Bing`, `DuckDuckGo`, `Yahoo Search`, `YouTube`, `GitHub`, `Brave Search`, `Yandex`, `Wikipedia`, `Startpage`, `Ecosia`, `Baidu`) más tablas `keyword_search_terms` y `moz_inputhistory`.
4. **Descargas:** archivo, tamaño, estado (`Complete`, etc.), nivel de riesgo (`Safe`, `Dangerous File`, etc.), URL origen y ruta de destino.

![Etapa 4 - Descargas](screenshots/04b_descargas_busquedas.png)

5. **Cookies:** dominio (`host`), nombre, categoría (`Autenticación / Sesión`, `Rastreo / Analítica`, `Preferencias / Técnica`), bandera `Secure`, bandera `HttpOnly` y fecha de último acceso.
6. **Sitios Más Visitados:** ranking acumulado por dominio con URLs únicas, descargas asociadas y primera/última visita observada.

---

## Etapa 5: Hallazgos Investigativos Relevantes y Conclusiones

![Etapa 5 - Hallazgos y Conclusiones](screenshots/05_hallazgos_forenses.png)

Presenta los hallazgos detectados automáticamente (`H-001` a `H-006`) clasificados por severidad (`ALTA`, `MEDIA`, `BAJA`) junto con las referencias puntuales de evidencia y las **conclusiones técnicas generadas** para el dictamen pericial.

---

## Etapa 6: Gráficos Estadísticos e Informe Técnico (HTML y PDF)

![Etapa 6 - Panel de Gráficos](screenshots/06_graficos_estadisticas.png)

- **Panel de Gráficos:** cuatro visualizaciones estadísticas interactivas:
  1. Top 10 sitios web más visitados.
  2. Actividad por hora del día (UTC), resaltando en **ámbar** la franja de madrugada (`00–05h`).
  3. Cronología diaria apilada (visitas, búsquedas y descargas).
  4. Distribución porcentual por navegador y conteo de hallazgos por severidad.
- **Vista Previa del Informe (10 Secciones):** previsualización en vivo del documento técnico completo antes de exportarlo.

![Etapa 6 - Vista Previa del Informe](screenshots/06b_vista_informe.png)

- Pulsa **Exportar Informe HTML** para generar un documento HTML autocontenido (con gráficos en Base64) o **Exportar Informe PDF** para generar el dictamen listo para entrega o impresión.

---

## Modo Línea de Comandos (CLI Opcional)

También es posible ejecutar un análisis automatizado sin abrir la ventana gráfica para generación rápida de informes:

```bash
.venv/bin/webtrace-forensics --cli \
  --mode disk_image \
  --source sample_evidence/disk_images/caso_corporativo_004.img \
  --case-number CASO-2026-004 \
  --case-name "Análisis Forense Corporativo" \
  --investigator "GaoxG24" \
  --out-dir reports_out
```

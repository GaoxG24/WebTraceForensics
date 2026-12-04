# WebTraceForensics

**Suite Open Source de Análisis Forense Digital enfocada en Historial de Navegación Web**  
*Proyecto Semestral 2026 — Ciberinformática | Universidad Tecnológica de Panamá (UTP - FISC)*  
**Tema 4: Análisis de Historial de Navegación Web**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/GUI-PySide6-41CD52?logo=qt&logoColor=white)](https://doc.qt.io/qtforpython-6/)
[![DFIR](https://img.shields.io/badge/DFIR-pyhindsight%20%2B%20TSK%20%2B%20ADB-1D4ED8)](#herramientas-forenses-integradas)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## Descripción del Problema que Resuelve

En una investigación forense digital sobre incidentes o delitos informáticos, reconstruir la actividad web de un equipo o dispositivo móvil suele requerir múltiples pasos manuales propensos a errores: detectar particiones en una imagen de disco, localizar las rutas distintas de cada navegador (**Chrome**, **Microsoft Edge**, **Brave**, **Opera**, **Mozilla Firefox**), extraer archivos por inodo sin alterar la evidencia, convertir marcas temporales incompatibles (**WebKit 1601** vs **PRTime 1970**), calcular hashes criptográficos y redactar manualmente el informe pericial.

**WebTraceForensics** unifica e integra herramientas forenses consolidadas (**The Sleuth Kit**, **`pyhindsight`**, **SQLite inmutable en solo lectura** y **ADB**) dentro de una aplicación gráfica guiada en **6 etapas**, reduciendo el tiempo de análisis desde horas de trabajo manual hasta segundos y generando automáticamente un **informe técnico completo de 10 secciones** en **HTML** y **PDF**.

---

## Video Demostrativo (YouTube)

- **Enlace al video demostrativo (~10 min):** `[PENDIENTE DE PUBLICACIÓN EN YOUTUBE ANTES DEL 15 DE DICIEMBRE DE 2026]`
- **Contenido cubierto:** explicación arquitectónica del proyecto, demostración paso a paso de las 6 etapas con evidencia de prueba, verificación de hashes, detección de hallazgos y exportación del informe PDF.

---

## Características Principales y Herramientas Forenses Integradas

- **Flujo Forense en 6 Etapas:**
  1. **Gestión del Caso:** captura de generales obligatorias, palabras clave de alerta personalizadas y guardado/carga de casos en `.json`.
  2. **Identificación de la Evidencia:**
     - **Imágenes Forenses de Disco (`.img`, `.dd`, `.raw`, `.E01`):** análisis no destructivo con **The Sleuth Kit** (`mmls`, `fsstat`, `fls`, `icat`) y `ewfinfo`.
     - **Perfiles / SQLite de Navegadores:** copias temporales aisladas leídas con URI `?mode=ro&immutable=1` + motor **`pyhindsight`** (`AnalysisSession`).
     - **Dispositivos Android vía ADB:** detección USB, inventario del sistema (`getprop`, `df`, `pm list packages`) y adquisición lógica read-only.
  3. **Integridad Criptográfica:** generación y comparación automática de hashes **MD5**, **SHA-1** y **SHA-256** antes y después de extraer los artefactos, exportable en `.json`.
  4. **Análisis Especializado Web:** cronología unificada, historial de visitas, extractor de búsquedas en 12 buscadores, auditoría de descargas peligrosas, clasificación de cookies y ranking de sitios más visitados con filtrado dinámico por texto y navegador.
  5. **Motor Heurístico de Hallazgos (`H-001` a `H-006`) y Conclusiones:** detección automática de ejecutables de riesgo, consultas anti-forense, **cookies huérfanas sin registro en historial**, canales de exfiltración, actividad de madrugada (`00–05h UTC`) y accesos directos por IP.
  6. **Visualizaciones y Reporte Técnico Automático (10 Secciones):** 4 gráficos estadísticos embebidos con **Matplotlib**, vista previa en la app y exportación a **HTML autocontenido** y **PDF** (**WeasyPrint** con respaldo automático **ReportLab**).

---

## Capturas de la Interfaz

| Etapa 1 — Gestión del Caso | Etapa 4 — Cronología Web Unificada |
|---|---|
| ![Etapa 1](docs/screenshots/01_gestion_caso.png) | ![Etapa 4](docs/screenshots/04_cronologia_navegacion.png) |

| Etapa 5 — Hallazgos Investigativos | Etapa 6 — Panel de Gráficos Estadísticos |
|---|---|
| ![Etapa 5](docs/screenshots/05_hallazgos_forenses.png) | ![Etapa 6](docs/screenshots/06_graficos_estadisticas.png) |

---

## Inicio Rápido

```bash
# 1. Crear entorno virtual e instalar dependencias
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e .

# 2. Lanzar la aplicación gráfica
.venv/bin/webtrace-forensics
```

Dentro de la aplicación, haz clic en **"Cargar Evidencia de Prueba"** en la barra superior y luego en **"Ejecutar Análisis Forense"** para probar de inmediato con la imagen real MBR+Ext4 incluida (`sample_evidence/disk_images/caso_corporativo_004.img`).

---

## Documentación Detallada

- [Manual de Instalación (Linux y Windows)](docs/MANUAL_INSTALACION.md)
- [Manual de Usuario (Paso a Paso Etapas 1–6)](docs/MANUAL_USUARIO.md)
- [Arquitectura Técnica y Módulos](docs/ARQUITECTURA.md)
- [Evidencia de Prueba y Datasets Públicos (Digital Corpora / DFRWS)](sample_evidence/README.md)

---

## Pruebas Automatizadas

```bash
.venv/bin/pytest -v
```

---

## Equipo y Licencia

- **Autores:** `GaoxG24` · `[Nombre del Integrante 2]` — Universidad Tecnológica de Panamá (FISC)
- **Docente:** Prof. Rafael Vejarano — *Ciberinformática (2026)*
- **Licencia:** Este proyecto es software de código abierto bajo la [Licencia MIT](LICENSE).

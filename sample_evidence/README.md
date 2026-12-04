# Evidencia de Prueba y Conjuntos de Datos Forenses

Este directorio contiene **evidencia sintética reproducible y libre de datos personales reales**, diseñada específicamente para demostrar las 6 etapas de análisis de **WebTraceForensics** conforme al *Proyecto Semestral de Ciberinformática (Tema 4: Análisis de Historial de Navegación Web)*.

---

## 1. Evidencia Incluida en el Repositorio

| Recurso | Ruta | Descripción técnica |
|---|---|---|
| Perfiles multi-navegador | `sample_evidence/workstation_profiles/` | Estructura simulada (`Users/carlos.mendoza/...` y `Windows/System32/`) con bases SQLite válidas de **Google Chrome**, **Microsoft Edge** y **Mozilla Firefox** (`History`, `Cookies`, `Preferences`, `Local State`, `places.sqlite`, `cookies.sqlite`). |
| Imagen forense de disco | `sample_evidence/disk_images/caso_corporativo_004.img` | Imagen cruda MBR (`DOS Partition Table`, partición Linux `0x83` en sector offset `2048`, sistema de archivos **Ext4**, `7,340,032` bytes) que encapsula los perfiles de navegador de `carlos.mendoza` para probar extracción inmutable con **The Sleuth Kit** (`mmls`, `fsstat`, `fls`, `icat`). |
| Script generador | `scripts/generate_test_evidence.py` | Regenera ambos conjuntos desde cero con marcas temporales WebKit (`1601-01-01 UTC`) y Mozilla PRTime (`1970-01-01 UTC`). |

### Escenario Forense Simulado (`CASO-2026-004`)

El conjunto sintético reproduce actividad normal mezclada con artefactos investigativos típicos para validar automáticamente las reglas heurísticas `H-001` a `H-006`:

- **Visitas normales y académicas:** `ecampus.utp.ac.pa`, `docs.python.org`, `stackoverflow.com`, `github.com`, `es.wikipedia.org`.
- **Consultas de búsqueda sospechosas (`H-002`):** términos como `"como borrar historial chrome sin dejar rastro"`, `"limpiar logs eventos windows evtx"`, `"exfiltrar archivos mega anonimo"` y `"herramienta mimikatz credenciales"`.
- **Descargas de riesgo (`H-001`):** `actualizador_critico.exe` (`danger_type = 1 / Dangerous File`) y `exfil_script.ps1` anotada en Firefox (`moz_annos`).
- **Cookies huérfanas / posible anti-forense (`H-003`):** cookies de sesión en `.transfer.sh` (Chrome) y `.proton.me` (Firefox) sin registro correspondiente en las tablas de historial de visitas.
- **Canales de exfiltración y horarios atípicos (`H-004`, `H-005`):** accesos a `mega.nz`, `pastebin.com` y `raw.githubusercontent.com` entre las `02:18 UTC` y `04:50 UTC`.
- **Acceso directo por IP (`H-006`):** `http://192.168.10.50:8080/panel` en Mozilla Firefox.

---

## 2. Regeneración Manual de la Evidencia de Prueba

Si deseas reconstruir los archivos de prueba después de limpiar el directorio:

```bash
.venv/bin/python scripts/generate_test_evidence.py
```

---

## 3. Cómo Cargar Datasets Públicos Externos (Caso Real / Académico)

**WebTraceForensics** procesa también imágenes y perfiles públicos estándar de investigación DFIR sin necesidad de modificar el código:

1. **Digital Corpora — M57-Patents Scenario (`pat.E01`, `charlie-2009-12-11.E01`, etc.):**
   - Descarga cualquiera de las imágenes forenses públicas desde [Digital Corpora](https://digitalcorpora.org/).
   - En la **Etapa 2 (Evidencia y Adquisición)** selecciona **Imagen Forense de Disco (`.img`, `.dd`, `.raw`, `.E01`)** y elige el archivo `.E01` o `.img`.
   - El módulo `tsk_adapter.py` detecta automáticamente la tabla de particiones con `mmls`, inspecciona con `fsstat`, localiza perfiles de Chrome/Edge/Firefox mediante `fls -r -p` y extrae por inodo (`icat`) sin montar ni alterar la imagen original.

2. **DFRWS / NIST CFReDS (Computer Forensics Reference Data Sets):**
   - Imágenes `.dd` / `.raw` de estaciones Windows o Android, o carpetas extraídas con estructuras `%LOCALAPPDATA%\Google\Chrome\User Data` o `.mozilla/firefox`.
   - Para carpetas extraídas, selecciona **Carpeta de Perfiles / Bases SQLite** en la Etapa 2.

3. **Dispositivo Android Físico o Emulador vía ADB:**
   - Activa la **Depuración USB** en el teléfono Android y conéctalo por cable USB.
   - Autoriza la huella RSA en pantalla y verifica la detección en la Etapa 2 con **Detectar Dispositivos ADB**.
   - El adaptador `adb_adapter.py` captura propiedades (`getprop`), particiones (`df -h`), navegadores instalados (`pm list packages`) y realiza adquisición lógica en perfiles accesibles (sin requerir root; si `/data/data/<paquete>` está restringido por permisos SELinux en equipos sin acceso root, la herramienta documenta explícitamente la restricción en el informe).

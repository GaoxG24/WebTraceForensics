# Manual de Instalación — WebTraceForensics

Esta guía detalla los pasos para instalar y ejecutar **WebTraceForensics** en entornos **Linux** (Arch Linux / CachyOS / Ubuntu / Debian) y **Windows 10/11**.

---

## 1. Requisitos del Sistema

### Software Base Obligatorio
- **Python 3.11 o superior** (probado con Python 3.14).
- **Git** (opcional, para clonar el repositorio).
- **Entorno gráfico** (X11, Wayland o escritorio de Windows para la interfaz PySide6).

### Herramientas Forenses del Sistema Recomendadas
Para habilitar el soporte completo de imágenes de disco (`.img`, `.dd`, `.raw`, `.E01`) y dispositivos móviles Android:

1. **The Sleuth Kit (`mmls`, `fsstat`, `fls`, `icat`)** y **`libewf` (`ewfinfo`)**
2. **Android Debug Bridge (`adb`)**
3. **Bibliotecas Pango / Cairo** (para exportación directa de PDF con `weasyprint`; si no están instaladas en el sistema, WebTraceForensics utiliza automáticamente **ReportLab** como respaldo sin fallar).

---

## 2. Instalación en Linux (Arch / CachyOS / Ubuntu / Debian)

### Paso 1: Instalar dependencias del sistema operativo

- **Arch Linux / CachyOS:**
  ```bash
  sudo pacman -S --needed python sleuthkit libewf android-tools pango cairo gdk-pixbuf2
  ```

- **Ubuntu / Debian:**
  ```bash
  sudo apt update
  sudo apt install -y python3 python3-venv python3-pip sleuthkit ewf-tools adb libpango-1.0-0 libpangoft2-1.0-0 libcairo2 libgdk-pixbuf2.0-0
  ```

### Paso 2: Clonar o abrir el proyecto y crear el entorno virtual

```bash
cd /ruta/al/repositorio/WebTraceForensics
python3 -m venv .venv
```

### Paso 3: Instalar dependencias Python en `.venv`

```bash
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e .
```

> **Nota:** Todas las bibliotecas de Python (`PySide6`, `matplotlib`, `jinja2`, `weasyprint`, `reportlab`, `pyhindsight`, `pytest`) quedan aisladas dentro de `.venv/`, sin contaminar el Python global del sistema.

---

## 3. Instalación en Windows 10 / 11

1. Instala **Python 3.11+** desde [python.org](https://www.python.org/downloads/) marcando **"Add python.exe to PATH"**.
2. Abre PowerShell en la carpeta del proyecto:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --upgrade pip
   .\.venv\Scripts\pip.exe install -r requirements.txt
   .\.venv\Scripts\pip.exe install --no-deps -e .
   ```
3. *(Opcional)* Para analizar imágenes forenses `.img`/`.dd`/`.E01` y dispositivos Android en Windows:
   - Descarga los binarios oficiales de **The Sleuth Kit para Windows** y agrega su carpeta `bin\` al `PATH`.
   - Descarga **Android SDK Platform Tools** (`adb.exe`) y agrega la carpeta al `PATH`.
   - Para PDF en Windows, si GTK/Pango no está instalado, **ReportLab** generará el archivo PDF automáticamente.

---

## 4. Verificación de la Instalación

Ejecuta la suite de pruebas automatizadas y verifica la disponibilidad del binario CLI/GUI:

```bash
.venv/bin/pytest -v
.venv/bin/webtrace-forensics --help
```

Para iniciar la interfaz gráfica de escritorio:

```bash
.venv/bin/webtrace-forensics
```

También es posible iniciar directamente con Python modular:

```bash
.venv/bin/python -m webtrace_forensics.main
```

# Manual de instalación

Hay dos formas de usar WebTraceForensics. La primera es la recomendada.

## Opción 1: instalador de Windows (dos clics)

Requisitos: Windows 10 u 11 de 64 bits. No necesita instalar Python ni ninguna otra cosa.

1. En [Releases](https://github.com/GaoxG24/WebTraceForensics/releases/latest) descargue `WebTraceForensics-Setup-2.2.0.exe`.
2. Haga doble clic en el archivo.
3. Si Windows muestra "Windows protegió su PC", pulse **Más información** y luego **Ejecutar de todas formas**. Aparece porque el instalador no tiene firma digital de pago.
4. Pulse **Instalar** y al terminar **Finalizar**.

El programa queda instalado en `%LOCALAPPDATA%\Programs\WebTraceForensics` y con accesos directos en el menú Inicio y el escritorio. No requiere permisos de administrador. Si ya tenía una versión anterior, el instalador la reemplaza.

Para desinstalar: Configuración de Windows, Aplicaciones, WebTraceForensics, Desinstalar.

## Opción 2: ejecutar desde el código

Requisitos: Windows, Linux o macOS con **Python 3.11, 3.12 o 3.13** (las dependencias todavía no publican paquetes para Python 3.14) y Git.

1. Descargar el proyecto:

```powershell
git clone https://github.com/GaoxG24/WebTraceForensics.git
cd WebTraceForensics
```

2. Crear un entorno virtual e instalar las dependencias:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

En Linux y macOS el comando del entorno es `.venv/bin/python`.

3. Abrir la aplicación:

```powershell
.venv\Scripts\python.exe -m webtrace_forensics.main
```

Comprobar que todo quedó bien instalado:

```powershell
.venv\Scripts\python.exe -m pip check
```

Debe responder `No broken requirements found.`

### Dependencias

Están en [requirements.txt](../requirements.txt) con la versión exacta con la que se probó: PySide6, matplotlib, reportlab, pyhindsight, pytsk3, libewf-python, libesedb-python, tzdata, regipy y tzlocal. También se puede instalar el paquete con `pip install .`, que crea el comando `webtrace-forensics`.

### Problemas frecuentes

| Síntoma | Solución |
|---|---|
| `pip` no encuentra `pytsk3`, `libewf-python`, `libesedb-python` o `PySide6` | Está usando Python 3.14 u otra versión no soportada. Use 3.11 a 3.13. |
| `python` no se reconoce | Instale Python desde python.org y marque "Add python.exe to PATH". |
| Windows bloquea el instalador | Vea el paso 3 de la opción 1. |

## Probar la instalación

Con la imagen pequeña incluida en el repositorio:

1. Descargue [evidencia/imagen_navegacion.E01](../evidencia/imagen_navegacion.E01) (373 KB).
2. Abra la aplicación. En la etapa 1 elija el tipo de evidencia `.e01` y siga el [manual de usuario](USUARIO.md).
3. En la etapa 3 el campo del hash de adquisición se llena solo con el que guarda el E01 y debe decir "Coincide con el SHA-1 calculado". El SHA-256 debe ser el de [evidencia/SHA256.txt](../evidencia/SHA256.txt).
4. El análisis debe dar 315 visitas, 31 sitios, 26 búsquedas, 7 descargas y 17 cookies, con 14 visitas de un archivo eliminado y 8 recuperadas del espacio libre.

Para una prueba con un disco real de 20 GB, siga [evidencia/LEEME.md](../evidencia/LEEME.md).

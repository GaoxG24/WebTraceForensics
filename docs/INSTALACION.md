# Manual de instalación

Hay dos formas de usar WebTraceForensics. La primera es la recomendada.

## Opción 1: instalador de Windows (dos clics)

Requisitos: Windows 10 u 11 de 64 bits. No necesita instalar Python ni ninguna otra cosa.

1. En [Releases](https://github.com/GaoxG24/WebTraceForensics/releases/latest) descargue `WebTraceForensics-Setup-2.0.0.exe` (unos 66 MB).
2. Haga doble clic en el archivo.
3. Si Windows muestra "Windows protegió su PC", pulse **Más información** y luego **Ejecutar de todas formas**. Aparece porque el instalador no tiene firma digital de pago.
4. Pulse **Instalar** y al terminar **Finalizar**.

El programa queda instalado en `%LOCALAPPDATA%\Programs\WebTraceForensics` y con accesos directos en el menú Inicio y el escritorio. No requiere permisos de administrador.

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

Están en [requirements.txt](../requirements.txt) con la versión exacta con la que se probó: PySide6, matplotlib, reportlab, pyhindsight, pytsk3, tzdata, regipy y tzlocal. También se puede instalar el paquete con `pip install .`, que crea el comando `webtrace-forensics`.

### Problemas frecuentes

| Síntoma | Solución |
|---|---|
| `pip` no encuentra `pytsk3` o `PySide6` | Está usando Python 3.14 u otra versión no soportada. Use 3.11 a 3.13. |
| `python` no se reconoce | Instale Python desde python.org y marque "Add python.exe to PATH". |
| Windows bloquea el instalador | Vea el paso 3 de la opción 1. |

## Probar la instalación

1. Descargue [evidencia/evidencia_prueba.zip](../evidencia/evidencia_prueba.zip) y descomprímala.
2. Abra la aplicación y siga el [manual de usuario](USUARIO.md) con `evidencia_prueba.dd`.
3. Compruebe que el SHA-256 de la etapa 3 coincide con [evidencia/SHA256.txt](../evidencia/SHA256.txt) y que el análisis da 83 visitas, 10 sitios, 9 búsquedas, 4 descargas y 14 cookies.

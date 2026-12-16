# WebTraceForensics

Herramienta de análisis forense del historial de navegación web, con interfaz gráfica, para imágenes forenses de disco.

Proyecto semestral 2026 de Ciberinformática, Universidad Tecnológica de Panamá (UTP, FISC), tema 4: Análisis de Historial de Navegación Web.

- Integrantes: Alan Pino y Gabriel Ortega.
- Versión actual: **2.2.0** ([registro de cambios](CHANGELOG.md)).
- Licencia: [MIT](LICENSE).
- Video de demostración: https://drive.google.com/file/d/1IBM0hKUfdGwj-BF-khWENiihdJXb-hma/view?usp=drive_link

## Qué problema resuelve

Reconstruir lo que se hizo en un equipo con sus navegadores obliga a localizar los archivos de cada navegador dentro de la imagen del disco, extraerlos sin tocar la evidencia, convertir fechas en formatos distintos, calcular huellas criptográficas, buscar lo que el usuario borró y redactar el informe a mano.

WebTraceForensics hace ese recorrido en seis etapas guiadas y termina con un informe en PDF.

## Qué puede hacer

- Leer imágenes **raw** (`.dd`, `.raw`, `.img`, `.001`, `.bin`) y **E01** (EnCase y FTK Imager, con uno o varios segmentos), en solo lectura.
- Calcular MD5, SHA-1 y SHA-256 de la imagen antes y después del análisis, y compararlos con el hash de adquisición (el que indica el investigador o el que guarda el propio E01).
- Extraer el historial, las búsquedas, las descargas, las cookies, el autocompletado de formularios y las extensiones de Chrome, Edge, Brave, Opera, Vivaldi y Firefox, el historial de Safari, y el historial, las descargas y las cookies de Internet Explorer.
- Mostrar las **cookies con su valor tal como está almacenado**: en texto, o en hexadecimal si el navegador las cifró (no se descifran).
- **Recuperar lo eliminado**: archivos de navegador borrados del sistema de archivos y registros borrados dentro de las bases de datos (espacio libre, WAL y journal). Cada registro indica si está Presente, es un Archivo eliminado o fue Recuperado del espacio libre. También señala las descargas cuyo archivo ya no está en su carpeta.
- Detectar la zona horaria de la propia imagen y mostrar todas las fechas en ella.
- Guardar un **registro de auditoría** con hora UTC de cada acción del investigador.
- Generar un informe PDF con gráficas, conclusiones y anexos.

## Etapas

| Etapa | Qué hace |
|---|---|
| 1. Datos del caso | Número, nombre, investigador, fecha, tipo de evidencia, descripción y observaciones. |
| 2. Imagen forense | Elegir la imagen. La herramienta la abre en solo lectura, detecta particiones y sistemas de archivos. |
| 3. Integridad | Calcula MD5, SHA-1 y SHA-256 de la imagen **antes** de analizarla y la compara con el hash de adquisición, si hay uno. Si la imagen cambia durante el análisis, el informe lo indica. |
| 4. Análisis web | Visitas, sitios, búsquedas, descargas, cookies, autocompletado, extensiones y cronología, con filtros por fecha, horario, tipo, navegador, perfil, sitio y texto. |
| 5. Árbol de navegación | Los datos separados por navegador y perfil, con exportación a CSV y del archivo original extraído. |
| 6. Informe | Vista previa con gráficas y exportación a PDF. |

## Capturas

Caso de ejemplo `CASO-2026-014`: análisis de un disco NTFS de 20 GB con Windows 7, Chrome e Internet Explorer (imagen pública del NIST, ver [Evidencia y caso de ejemplo](#evidencia-y-caso-de-ejemplo)).

| | |
|---|---|
| ![Datos del caso](docs/capturas/01_datos_del_caso.png) | ![Integridad](docs/capturas/03_integridad.png) |
| ![Análisis y conclusiones](docs/capturas/04_analisis_conclusiones.png) | ![Cookies con su valor](docs/capturas/08_analisis_cookies.png) |
| ![Árbol de navegación](docs/capturas/15_arbol_navegacion.png) | ![Gráficas del informe](docs/capturas/16_informe_graficas.png) |

Con una imagen E01 que contiene registros borrados:

| | |
|---|---|
| ![Registros eliminados y recuperados](docs/capturas/12_registros_recuperados.png) | ![E01 con hash de adquisición](docs/capturas/14_integridad_e01.png) |

Más capturas, incluidas las páginas del PDF, en [docs/capturas](docs/capturas).

## Contraste con Autopsy

Sobre la misma imagen, los dos programas dan las mismas 145 visitas y 246 cookies de Chrome, y 271 frente a 272 visitas de Internet Explorer. Los dos muestran que se borraron los instaladores de Eraser y CCleaner. La comparación completa, con las diferencias explicadas, está en [docs/CORRELACION.md](docs/CORRELACION.md).

| Autopsy | WebTraceForensics |
|---|---|
| ![Descargas borradas en Autopsy](docs/capturas/28_autopsy_descargas_borradas.png) | ![Descargas en WebTraceForensics](docs/capturas/07_analisis_descargas.png) |

## Instalación rápida (Windows)

1. Descargue `WebTraceForensics-Setup-2.2.0.exe` desde [Releases](https://github.com/GaoxG24/WebTraceForensics/releases/latest).
2. Ábralo y siga el asistente. Se instala solo para su usuario, sin permisos de administrador.
3. Abra WebTraceForensics desde el menú Inicio o el escritorio.

Windows puede mostrar el aviso de SmartScreen porque el instalador no está firmado: elija "Más información" y "Ejecutar de todas formas".

Para ejecutarlo desde el código, vea el [manual de instalación](docs/INSTALACION.md).

## Documentación

- [Manual de instalación](docs/INSTALACION.md)
- [Manual de usuario](docs/USUARIO.md)
- [Correlación con Autopsy](docs/CORRELACION.md)
- [Registro de cambios](CHANGELOG.md)

## Evidencia y caso de ejemplo

La carpeta [evidencia](evidencia) contiene:

- [informe_CASO-2026-014.pdf](evidencia/informe_CASO-2026-014.pdf): el informe que genera la herramienta para el caso `CASO-2026-014`, con 123 páginas. Se hizo con la imagen **pública del NIST** "Data Leakage Case" ([CFReDS](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)): el disco de un equipo con Windows 7, Chrome e Internet Explorer, de 20 GB. Esa imagen no está en el repositorio por su tamaño; en [evidencia/LEEME.md](evidencia/LEEME.md) están los enlaces, cómo descomprimirla y sus hashes. Resultado: 416 visitas a 72 sitios, 55 búsquedas, 4 descargas (dos de ellas de archivos que ya no existen) y 590 cookies.
- [imagen_navegacion.E01](evidencia/imagen_navegacion.E01): una imagen **sintética** pequeña (373 KB comprimida, 64 MiB de disco FAT16) con datos inventados, para probar la herramienta sin descargar nada. Contiene Chrome, Firefox y Safari, registros borrados, un perfil eliminado, autocompletado y extensiones. Da 315 visitas a 31 sitios, 26 búsquedas, 7 descargas, 17 cookies, 8 entradas de autocompletado y 3 extensiones; de las visitas, 14 vienen de un archivo eliminado y 8 se recuperaron del espacio libre. Su informe está en [informe_CASO-2026-015.pdf](evidencia/informe_CASO-2026-015.pdf).
- [SHA256.txt](evidencia/SHA256.txt): los hashes para comprobar las imágenes.

## Seguridad

- La imagen original nunca se modifica: se abre en solo lectura y los archivos se extraen a una carpeta temporal que se borra al terminar.
- Las cookies se muestran como están almacenadas. Los valores cifrados salen en hexadecimal y no se descifran. El informe y los CSV con esos valores deben tratarse como información sensible.
- Los datos de la imagen se tratan como no confiables: los CSV neutralizan fórmulas, los textos del PDF se escapan y las rutas se validan.
- El análisis es local: no se envía nada a internet.

## Alcance y límites

- Formatos de imagen: `.dd`, `.raw`, `.img`, `.001`, `.bin` y `.E01` (no el formato Ex01).
- Sistemas de archivos: NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS e ISO9660.
- Navegadores: Chrome, Edge, Brave, Opera y Vivaldi (Chromium), Firefox, Safari e Internet Explorer. No lee los archivos `index.dat` antiguos.
- La recuperación de registros eliminados es parcial y heurística: conserva dirección, título y última visita, y la fecha debe contrastarse. No reconstruye cookies ni descargas borradas.
- Un archivo extraído no puede pasar de 2 GiB.
- La herramienta muestra lo que hay en la imagen y no emite juicios sobre las personas. 
- La zona horaria se detecta de la propia imagen (registro de Windows `SYSTEM`, o `/etc/timezone` y `/etc/localtime` en Linux y macOS). Si no se encuentra, se usa UTC y el informe lo dice. Un nombre de zona de Windows no identifica un país: "SA Pacific Standard Time" sirve para Panamá, Colombia o Perú.

## Tecnologías

Python 3.11 a 3.13, PySide6 (interfaz), pytsk3 (The Sleuth Kit, lectura de imágenes), libewf-python (imágenes E01), libesedb-python (Internet Explorer), pyhindsight (verificación del análisis de Chromium), matplotlib (gráficas), ReportLab (PDF), regipy (registro de Windows) y tzlocal/tzdata (zonas horarias). Versiones exactas en [requirements.txt](requirements.txt).

## Estructura del repositorio

```
webtrace_forensics/   código de la aplicación
docs/                 manuales y capturas
evidencia/            imágenes de prueba, hashes e informes de ejemplo
CHANGELOG.md          registro de cambios
pyproject.toml        datos del paquete
requirements.txt      dependencias con versión fija
LICENSE               licencia MIT
```

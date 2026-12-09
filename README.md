# WebTraceForensics

Herramienta de análisis forense del historial de navegación web, con interfaz gráfica, para imágenes forenses de disco.

Proyecto semestral 2026 de Ciberinformática, Universidad Tecnológica de Panamá (UTP, FISC), tema 4: Análisis de Historial de Navegación Web.

- Integrantes: Alan Pino y Gabriel Ortega.
- Licencia: [MIT](LICENSE).
- Video de demostración: **pendiente de publicar en YouTube antes del 15 de diciembre de 2026** (el enlace se agregará aquí).

## Qué problema resuelve

Reconstruir lo que se hizo en un equipo con sus navegadores obliga a localizar los archivos de cada navegador dentro de la imagen del disco, extraerlos sin tocar la evidencia, convertir fechas en formatos distintos, calcular huellas criptográficas y redactar el informe a mano.

WebTraceForensics hace ese recorrido en seis etapas guiadas y termina con un informe en PDF de diez secciones.

## Etapas

| Etapa | Qué hace |
|---|---|
| 1. Datos del caso | Número, nombre, investigador, fecha, tipo de evidencia, descripción y observaciones. |
| 2. Imagen forense | Elegir la imagen. La herramienta la abre en solo lectura, detecta particiones y sistemas de archivos. |
| 3. Integridad | Calcula MD5, SHA-1 y SHA-256 de la imagen **antes** de analizarla. Si cambia durante el análisis, el informe lo indica. |
| 4. Análisis web | Visitas, sitios, búsquedas, descargas, cookies y cronología, con filtros por fecha, horario, tipo, navegador, perfil, sitio y texto. |
| 5. Árbol de navegación | Los datos separados por navegador y perfil, con exportación a CSV y del archivo original extraído. |
| 6. Informe | Vista previa con gráficas y exportación a PDF. |

## Capturas

| | |
|---|---|
| ![Datos del caso](docs/capturas/01_datos_del_caso.png) | ![Integridad](docs/capturas/03_integridad.png) |
| ![Análisis y conclusiones](docs/capturas/04_analisis_conclusiones.png) | ![Filtro de descargas](docs/capturas/09_analisis_con_filtro.png) |
| ![Árbol de navegación](docs/capturas/10_arbol_navegacion.png) | ![Gráficas del informe](docs/capturas/11_informe_graficas.png) |

Más capturas, incluidas las páginas del PDF, en [docs/capturas](docs/capturas). Un informe completo generado con la evidencia de prueba está en [evidencia/informe_ejemplo.pdf](evidencia/informe_ejemplo.pdf).

## Instalación rápida (Windows)

1. Descargue `WebTraceForensics-Setup-2.0.0.exe` desde [Releases](https://github.com/GaoxG24/WebTraceForensics/releases/latest).
2. Ábralo y siga el asistente. Se instala solo para su usuario, sin permisos de administrador.
3. Abra WebTraceForensics desde el menú Inicio o el escritorio.

Windows puede mostrar el aviso de SmartScreen porque el instalador no está firmado: elija "Más información" y "Ejecutar de todas formas".

Para ejecutarlo desde el código, vea el [manual de instalación](docs/INSTALACION.md).

## Documentación

- [Manual de instalación](docs/INSTALACION.md)
- [Manual de usuario](docs/USUARIO.md)

## Evidencia de prueba

La carpeta [evidencia](evidencia) contiene una imagen forense **sintética** (datos inventados, sin información de personas reales):

- `evidencia_prueba.zip`: la imagen `evidencia_prueba.dd` comprimida (64 MiB descomprimida, sistema FAT16, perfiles de Chrome y Firefox de un usuario ficticio y la configuración de zona horaria de Windows).
- `SHA256.txt`: el SHA-256 de la imagen para comprobar que se descomprimió bien.
- `informe_ejemplo.pdf`: el informe que genera la herramienta con esa imagen.

Con esa imagen se obtienen 83 visitas a 10 sitios, 9 búsquedas, 4 descargas y 14 cookies.

## Seguridad

- La imagen original nunca se modifica: se abre en solo lectura y los archivos se extraen a una carpeta temporal que se borra al terminar.
- Las cookies se cuentan y se clasifican por nombre, pero no se descifran ni se muestran sus valores.
- Los datos de la imagen se tratan como no confiables: los CSV neutralizan fórmulas, los textos del PDF se escapan y las rutas se validan.
- El análisis es local: no se envía nada a internet.

## Alcance y límites

- Solo analiza imágenes forenses en bruto: `.dd`, `.raw`, `.img`, `.001` y `.bin`. El formato E01 no está soportado; hay que exportarlo a raw antes.
- Sistemas de archivos: NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS e ISO9660.
- Navegadores: Chrome, Edge, Brave, Opera y Vivaldi (Chromium) y Firefox. Lee historial y cookies.
- Un archivo extraído no puede pasar de 2 GiB.
- La herramienta muestra lo que hay en la imagen y no emite juicios sobre las personas. Es una herramienta académica de apoyo: los hallazgos deben contrastarse con otra herramienta forense, como Autopsy, antes de usarse como prueba.
- La zona horaria se detecta de la propia imagen (registro de Windows `SYSTEM`, o `/etc/timezone` y `/etc/localtime` en Linux y macOS). Si no se encuentra, se usa UTC y el informe lo dice. Un nombre de zona de Windows no identifica un país: "SA Pacific Standard Time" sirve para Panamá, Colombia o Perú.

## Tecnologías

Python 3.11 a 3.13, PySide6 (interfaz), pytsk3 (The Sleuth Kit, lectura de imágenes), pyhindsight (verificación del análisis de Chromium), matplotlib (gráficas), ReportLab (PDF), regipy (registro de Windows) y tzlocal/tzdata (zonas horarias). Versiones exactas en [requirements.txt](requirements.txt).

## Estructura del repositorio

```
webtrace_forensics/   código de la aplicación
docs/                 manuales y capturas
evidencia/            imagen de prueba, hash e informe de ejemplo
pyproject.toml        datos del paquete
requirements.txt      dependencias con versión fija
LICENSE               licencia MIT
```

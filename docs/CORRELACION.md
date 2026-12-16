# Correlación con Autopsy

El resultado de WebTraceForensics 2.2.0 se contrastó con **Autopsy 4.23.1**, un programa forense de uso establecido, sobre la misma imagen y con los mismos datos de caso. En Autopsy solo se usó el análisis web (módulo de ingesta **Recent Activity**).

| Dato | Valor en los dos programas |
|---|---|
| Número de caso | CASO-2026-014 |
| Investigador | Alan Pino |
| Evidencia | `cfreds_2015_data_leakage_pc.dd` (NIST CFReDS, Data Leakage Case, 20 GB) |
| SHA-256 | `026c143638295db1fbfa598c5b35bcac4860ba73ec5da1cc87b67afd598be4e2` |
| Fecha de la comparación | 2026-12-16 |

## Resultado

| Artefacto | Autopsy | WebTraceForensics | Lectura |
|---|---|---|---|
| Historial de Chrome | 145 | 145 | Coinciden: las mismas 118 direcciones. |
| Historial de Internet Explorer | 272 | 271 | Prácticamente igual. Internet Explorer guarda dos listas de historial que se solapan y la herramienta une las filas con la misma dirección y hora. |
| Cookies de Chrome | 246 | 246 | Coinciden. |
| Cookies de Internet Explorer | 125 | 344 | Los mismos 115 sitios. Autopsy muestra una fila por archivo de cookies; la herramienta muestra cada cookie que hay dentro de los 125 archivos. |
| Descargas de Chrome | 5 filas | 2 | Son 2 archivos. Autopsy anota una fila por cada redirección. |
| Descargas de Internet Explorer | 4 marcas sin dirección | 2 con dirección y fecha | Ver la sección de borrados. |
| Búsquedas en Chrome | 23 (7 textos) | 31 (11 textos) | La herramienta incluye los 7 textos de Autopsy y añade 4 que Chrome guarda en su tabla de búsquedas: `security checkpoint cd-r`, `outlook 2013 settings`, `comapny` y `emmy noether`. |
| Búsquedas en Internet Explorer | 26 (15 textos) | 24 (15 textos) | Los mismos 15 textos. |
| Extensiones de Chrome | 42 | 40 | La herramienta omite las entradas sin manifiesto ni ruta. |

Autopsy indica **1611** elementos en "Web History". De ellos, solo 417 son los de la tabla anterior (145 de Chrome y 272 de Internet Explorer). El resto sale de archivos `index.dat` antiguos:

- 832 de `IETldCache`, que es la lista de terminaciones de dominio de Internet Explorer y no actividad del usuario.
- 362 de `Temporary Internet Files`, en el formato antiguo que la herramienta no lee.

Autopsy saca además 14 búsquedas de esos archivos. Sus 13 textos distintos son lo que el autocompletado de Google registró mientras se escribía (`i`, `in`, `int`…) o ya aparecen en la herramienta.

![Resumen de Autopsy](capturas/25_autopsy_resumen.png)

![Historial en Autopsy](capturas/26_autopsy_historial.png)

![Análisis en WebTraceForensics](capturas/04_analisis_conclusiones.png)

![Búsquedas en Autopsy](capturas/27_autopsy_busquedas.png)

## Archivos borrados

En esta imagen se descargaron con Internet Explorer dos programas para borrar rastros, **Eraser** y **CCleaner**, y después se eliminaron sus instaladores.

| Archivo | Autopsy | WebTraceForensics |
|---|---|---|
| `Eraser 6.2.0.2962.exe` | Marca de descarga (`Zone.Identifier`) en estado *Unallocated*, modificada el 2015-03-25 09:47:40 EST | Descarga del 2015-03-25 10:47:44 -0400 desde sourceforge.net, "Archivo descargado ya no existe" |
| `ccsetup504.exe` | Marca de descarga en estado *Unallocated* | Descarga del 2015-03-25 10:48:30 -0400 desde piriform.com, "Archivo descargado ya no existe" |

Las dos fuentes son independientes (el sistema de archivos en Autopsy y la base de Internet Explorer en la herramienta) y coinciden con 4 segundos de diferencia: 09:47:40 EST y 10:47:44 -0400 son la misma hora, 14:47 UTC.

![Descarga borrada en Autopsy](capturas/28_autopsy_descargas_borradas.png)

![Descargas en WebTraceForensics](capturas/07_analisis_descargas.png)

En las bases de Chrome de esta imagen no se recuperó historial borrado del espacio libre. La recuperación desde el espacio libre se demuestra con la imagen sintética del caso `CASO-2026-015` (ver [evidencia](../evidencia/LEEME.md)).

## Diferencias de hora

- **Chrome**: cada hora que muestra Autopsy aparece igual en la herramienta. Cuando una dirección se visitó varias veces, Autopsy muestra en todas sus filas la hora de la última visita y la herramienta la de cada una.
- **Internet Explorer**: en Autopsy las horas del historial aparecen **7 horas antes** (25 200 segundos, con desviaciones de segundos en algunas filas). Las horas de WebTraceForensics coinciden con las fechas que el sistema de archivos guarda para las descargas. No se determinó la causa en Autopsy.
- Autopsy muestra las horas en EST y la herramienta en la zona de la evidencia con su horario de verano (-0400).

## Lo que la herramienta no lee

- Los archivos `index.dat` antiguos de Internet Explorer.
- Las marcas `Zone.Identifier`. Por eso no aparecen el instalador de Internet Explorer 11 ni un ejecutable de la papelera (`$RJEMT64.exe`), que Autopsy sí lista sin dirección de origen.
- Los favoritos y la caché del navegador.

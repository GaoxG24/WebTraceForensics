# Manual de usuario

La aplicación avanza en seis etapas. La barra superior muestra en cuál está. Se avanza con **Continuar** una vez completada la etapa y se vuelve con **Anterior**.

Las capturas son del caso `CASO-2026-014`, hecho con la imagen pública del NIST descrita en [evidencia](../evidencia/LEEME.md).

## 1. Datos del caso

![Datos del caso](capturas/01_datos_del_caso.png)

| Campo | Obligatorio | Contenido |
|---|---|---|
| Número de caso | Sí | Identificador del caso, por ejemplo `CASO-2026-014`. |
| Nombre del caso | Sí | Título corto. |
| Investigador responsable | Sí | Quien hace el análisis. |
| Fecha del análisis | Sí | Se propone la de hoy. |
| Tipo de evidencia | Sí | Extensión de la imagen que se va a cargar (`.dd`, `.raw`, `.img`, `.001`, `.bin` o `.e01`). |
| Descripción del caso | No | Qué se investiga. |
| Observaciones | No | Cualquier nota, por ejemplo sobre la cadena de custodia o el alcance. |

Pulse **Continuar**.

## 2. Imagen forense

![Imagen forense](capturas/02_imagen_forense.png)

1. Pulse **Elegir imagen** y seleccione el archivo. Debe tener la extensión indicada en el paso 1. Si la imagen E01 tiene varios segmentos (`.E01`, `.E02`...), elija el primero y deje los demás en la misma carpeta.
2. La herramienta lo abre en solo lectura.
3. Si el archivo no se puede usar, muestra el motivo en rojo (por ejemplo, un E01 dañado o que le faltan segmentos).

## 3. Integridad

![Integridad](capturas/03_integridad.png)

Se calculan MD5, SHA-1 y SHA-256 de la imagen. En un E01 se calculan sobre el contenido del disco, no sobre el archivo E01.

El campo **Hash de adquisición (opcional)** sirve para escribir el hash que dio el equipo que adquirió la imagen (32, 40 o 64 caracteres hexadecimales). La herramienta lo compara con el calculado y lo dice debajo: "Coincide" o "No coincide". Si no coincide, pregunta si desea continuar. Un E01 trae su propio hash de adquisición: el campo se llena solo.

![Integridad de un E01](capturas/14_integridad_e01.png)

Al continuar se analiza la imagen y, al terminar, se vuelve a calcular el SHA-256 para comprobar que no cambió; el resultado queda en el informe ("Verificado").

## 4. Análisis web

![Análisis](capturas/04_analisis_conclusiones.png)

Arriba están los totales (visitas, sitios, búsquedas, descargas y cookies) y debajo las pestañas:

| Pestaña | Contenido |
|---|---|
| Conclusiones | Texto con los sitios más visitados, búsquedas, descargas, cookies, autocompletado, extensiones y registros eliminados. |
| Hallazgos por sitio | Una fila por sitio con visitas, direcciones, búsquedas, descargas, cookies y primera y última visita. Al elegir un sitio se ven sus registros debajo. |
| Cronología | Todos los eventos ordenados por fecha, con navegador, sitio y detalle. |
| Historial, Búsquedas, Descargas | Las tablas con cada registro. |
| Cookies | Cada cookie con su **valor** y cómo está almacenado. |
| Autocompletado | Lo que el navegador guardó de los formularios: campo, valor y cuántas veces se usó. |
| Extensiones | Las extensiones instaladas, su versión, fecha de instalación y si están activas. |
| Evidencia y artefactos | Datos de la imagen y los archivos extraídos con su inodo, ruta y SHA-256. |

Todas las fechas se muestran en la zona horaria que la herramienta detectó en la imagen, con su desfase, por ejemplo `2015-03-22 11:10:52 -0400`. El origen de la zona está en la pestaña "Evidencia y artefactos".

### Cookies

![Cookies](capturas/08_analisis_cookies.png)

El valor se muestra tal como está en la base de datos del navegador. La columna **Almacenamiento** dice cuál es el caso:

- **Texto**: el valor se lee directamente.
- **Cifrado (hexadecimal)**: el navegador lo cifró (en Windows, con DPAPI) y se muestra en hexadecimal. La herramienta no lo descifra.
- **Vacío**: la cookie no tiene valor.

### Condición de cada registro

Cada visita, búsqueda, descarga, cookie y evento tiene una columna **Condición**:

| Condición | Significa |
|---|---|
| Presente | El registro está en una base de datos del navegador que se puede leer. |
| Archivo eliminado | El registro viene de un archivo del navegador que el usuario borró del sistema de archivos, pero cuyos datos seguían en el disco. |
| Recuperado del espacio libre | El registro estaba borrado dentro de la base de datos y se encontró en su espacio libre o en sus archivos WAL o journal. Es parcial (dirección, título y última visita) y su fecha debe contrastarse. |
| Archivo descargado ya no existe | Solo en descargas: el registro se lee, pero el archivo descargado ya no está en su carpeta (fue borrado o movido). |

![Registros eliminados y recuperados](capturas/12_registros_recuperados.png)

![Columna Condición](capturas/13_historial_condicion.png)

### Filtros

![Filtro de descargas](capturas/11_analisis_con_filtro.png)

Los filtros se combinan y afectan a los totales, las tablas y el informe:

- **Desde** y **Hasta**: solo ofrecen los meses en los que hubo actividad.
- **Horario**: franja del día.
- **Tipo**: visitas, búsquedas, descargas, cookies, autocompletado o extensiones.
- **Navegador**, **Perfil** y **Sitio**.
- **Buscar**: texto libre (también busca en el valor de las cookies).
- **Quitar filtros** restablece todo.

El texto bajo los filtros indica cuántos registros coinciden.

## 5. Árbol de navegación

![Árbol](capturas/15_arbol_navegacion.png)

Los registros se organizan por imagen, navegador y perfil. Cada perfil tiene los nodos Cronología, Historial, Búsquedas, Descargas, Cookies, Autocompletado, Extensiones y Archivos extraídos, con la cantidad de registros entre paréntesis. Al elegir un nodo se ven sus registros y el cuadro **Buscar** los filtra.

Las copias de seguridad que Chrome guarda en `Snapshots` se analizan como un perfil aparte, por ejemplo `Default (Snapshot 158.0.8127.108)`. Los registros que ya están en el perfil principal no se repiten: ese perfil muestra solo lo que existe únicamente en la copia, además de sus archivos extraídos.

- **Exportar CSV** guarda los registros mostrados.
- **Exportar archivo original** extrae de la imagen el archivo del navegador (por ejemplo el `History` de Chrome) tal como estaba y comprueba que su SHA-256 es el mismo del análisis.

Cada exportación queda anotada en el registro de auditoría.

## 6. Informe

![Informe](capturas/16_informe_graficas.png)

Muestra la vista previa con las gráficas. Pulse **Exportar PDF** y elija dónde guardarlo. El informe se genera a partir de los datos del caso y respeta los filtros activos.

Secciones del informe:

1. Información general del caso
2. Información de la evidencia
3. Validación de integridad (incluye la comparación con el hash de adquisición)
4. Metodología utilizada
5. Herramientas empleadas
6. Resultados del análisis (historial, búsquedas, descargas, autocompletado y extensiones)
7. Hallazgos relevantes (incluye los registros eliminados o recuperados)
8. Evidencia gráfica
9. Conclusiones técnicas
10. Anexos (cookies con su valor, artefactos extraídos, bitácora técnica y registro de auditoría)

![Conclusiones del informe](capturas/20_pdf_conclusiones.png)

Más páginas del PDF: [portada](capturas/17_pdf_portada.png), [caso y evidencia](capturas/18_pdf_caso_y_evidencia.png), [hallazgos](capturas/19_pdf_hallazgos.png), [cookies](capturas/21_pdf_cookies.png), [registro de auditoría](capturas/22_pdf_auditoria.png), [registros eliminados](capturas/23_pdf_eliminados.png) y [E01](capturas/24_pdf_integridad_e01.png).

## Preguntas frecuentes

**¿Modifica la imagen?** No. Se abre en solo lectura y los archivos se copian a una carpeta temporal que se borra al terminar.

**¿Lee imágenes E01?** Sí, incluidas las de varios segmentos. No lee el formato Ex01.

**¿Muestra el contenido de las cookies?** Sí, tal como están almacenadas. Las que el navegador cifró salen en hexadecimal; la herramienta no las descifra. Trate el informe como información sensible.

**¿Encuentra lo que el usuario borró?** Lo que aún está en el disco: archivos de navegador eliminados y registros borrados dentro de las bases de datos. Si el navegador o el sistema ya sobrescribieron esos datos, no aparecen. Lo recuperado es parcial y heurístico.

**¿Lee Internet Explorer?** Sí: el historial y las descargas de `WebCacheV01.dat` y los archivos de cookies. No lee los `index.dat` de versiones antiguas.

**¿Qué pasa si la imagen no tiene configuración de zona horaria?** Se usa UTC y el informe lo indica en la sección 2.

**¿Dónde queda el registro de lo que hice?** En el anexo 10.5 del informe, con la hora UTC de cada acción.

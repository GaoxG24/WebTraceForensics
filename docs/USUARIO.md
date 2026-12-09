# Manual de usuario

La aplicación avanza en seis etapas. La barra superior muestra en cuál está. Se avanza con **Continuar** una vez completada la etapa y se vuelve con **Anterior**.

Los ejemplos usan la imagen de prueba `evidencia_prueba.dd` (ver [evidencia](../evidencia)).

## 1. Datos del caso

![Datos del caso](capturas/01_datos_del_caso.png)

| Campo | Obligatorio | Contenido |
|---|---|---|
| Número de caso | Sí | Identificador del caso, por ejemplo `CASO-2026-001`. |
| Nombre del caso | Sí | Título corto. |
| Investigador responsable | Sí | Quien hace el análisis. |
| Fecha del análisis | Sí | Se propone la de hoy. |
| Tipo de evidencia | Sí | Extensión de la imagen que se va a cargar (`.dd`, `.raw`, `.img`, `.001`, `.bin`). |
| Descripción del caso | No | Qué se investiga. |
| Observaciones | No | Cualquier nota, por ejemplo sobre la cadena de custodia. |

Pulse **Continuar**.

## 2. Imagen forense

![Imagen forense](capturas/02_imagen_forense.png)

1. Pulse **Elegir imagen** y seleccione el archivo. Debe tener la extensión indicada en el paso 1.
2. La herramienta lo abre en solo lectura y muestra tamaño, particiones y sistema de archivos.
3. Si el archivo no se puede usar, muestra el motivo en rojo (por ejemplo, formato E01 no soportado).

## 3. Integridad

![Integridad](capturas/03_integridad.png)

Se calculan MD5, SHA-1 y SHA-256 de la imagen. Anótelos o compárelos con los del equipo que adquirió la imagen: deben ser iguales. Al continuar se analiza la imagen y, al terminar, se vuelve a calcular el SHA-256 para comprobar que no cambió; el resultado queda en el informe ("Verificado").

## 4. Análisis web

![Análisis](capturas/04_analisis_conclusiones.png)

Arriba están los totales (visitas, sitios, búsquedas, descargas y cookies) y debajo las pestañas:

| Pestaña | Contenido |
|---|---|
| Conclusiones | Texto con los sitios más visitados, búsquedas, descargas y cookies. |
| Hallazgos por sitio | Una fila por sitio con visitas, direcciones, búsquedas, descargas, cookies y primera y última visita. Al elegir un sitio se ven sus registros debajo. |
| Cronología | Todos los eventos ordenados por fecha, con navegador, sitio y detalle. |
| Historial, Búsquedas, Descargas, Cookies | Las tablas con cada registro. |
| Evidencia y artefactos | Datos de la imagen y los archivos extraídos con su inodo, ruta y SHA-256. |

Todas las fechas se muestran en la zona horaria que la herramienta detectó en la imagen, con su desfase, por ejemplo `2026-12-04 01:40:00 -0500`. El origen de la zona está en la pestaña "Evidencia y artefactos".

### Filtros

![Filtro de descargas](capturas/09_analisis_con_filtro.png)

Los filtros se combinan y afectan a los totales, las tablas y el informe:

- **Desde** y **Hasta**: solo ofrecen los meses en los que hubo actividad.
- **Horario**: franja del día.
- **Tipo**: visitas, búsquedas, descargas o cookies.
- **Navegador**, **Perfil** y **Sitio**.
- **Buscar**: texto libre.
- **Quitar filtros** restablece todo.

El texto bajo los filtros indica cuántos registros coinciden.

## 5. Árbol de navegación

![Árbol](capturas/10_arbol_navegacion.png)

Los registros se organizan por imagen, navegador y perfil. Cada perfil tiene los nodos Cronología, Historial, Búsquedas, Descargas, Cookies y Archivos extraídos, con la cantidad de registros entre paréntesis. Al elegir un nodo se ven sus registros y el cuadro **Buscar** los filtra.

- **Exportar CSV** guarda los registros mostrados.
- **Exportar archivo original** extrae de la imagen el archivo del navegador (por ejemplo el `History` de Chrome) tal como estaba.

## 6. Informe

![Informe](capturas/11_informe_graficas.png)

Muestra la vista previa con las gráficas. Pulse **Exportar PDF** y elija dónde guardarlo. El informe se genera a partir de los datos del caso y respeta los filtros activos.

Secciones del informe:

1. Información general del caso
2. Información de la evidencia
3. Validación de integridad
4. Metodología utilizada
5. Herramientas empleadas
6. Resultados del análisis
7. Hallazgos relevantes
8. Evidencia gráfica
9. Conclusiones técnicas
10. Anexos

![Página del informe](capturas/15_pdf_conclusiones.png)

Páginas del PDF de ejemplo: [portada](capturas/12_pdf_portada.png), [caso y evidencia](capturas/13_pdf_caso_y_evidencia.png), [hallazgos](capturas/14_pdf_hallazgos.png).

## Preguntas frecuentes

**¿Modifica la imagen?** No. Se abre en solo lectura y los archivos se copian a una carpeta temporal que se borra al terminar.

**¿Por qué no lee mi imagen `.E01`?** No está soportada. Expórtela a formato raw (`.dd`) con la herramienta con la que la adquirió.

**¿Muestra contraseñas o el contenido de las cookies?** No. Solo cuenta y clasifica las cookies por su nombre.

**¿Qué pasa si la imagen no tiene configuración de zona horaria?** Se usa UTC y el informe lo indica en la sección 2.

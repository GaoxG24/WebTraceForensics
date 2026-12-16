# Registro de cambios

## 2.2.0 (2026-12-16)

### Novedades

- **Internet Explorer.** Se leen el historial y las descargas de `WebCacheV01.dat` y los archivos de cookies, con sus búsquedas.
- **Descargas borradas.** Una descarga cuyo archivo ya no está en su carpeta se marca como "Archivo descargado ya no existe" y aparece en las conclusiones y en la sección 7.3 del informe.
- **Contraste con Autopsy** documentado en `docs/CORRELACION.md`.

### Correcciones

- Los enlaces de categorías de Bing News ya no se cuentan como búsquedas.
- En el informe, las huellas de los archivos de cookies de Internet Explorer van en una sola tabla, y las extensiones indican de qué usuario son.
- Las copias de seguridad de Chrome (`User Data\Snapshots`) se sumaban al perfil `Default` y duplicaban visitas y descargas. Ahora los registros repetidos se omiten, lo que solo existe en una copia aparece en un perfil marcado como `Snapshot`, y el informe anota cuántos se omitieron.

## 2.1.0 (2026-12-10)

### Novedades

- **Imágenes E01.** La herramienta lee directamente archivos E01 (formato de EnCase y FTK Imager), incluidos los de varios segmentos, sin exportarlos antes a raw. Las huellas MD5, SHA-1 y SHA-256 se calculan sobre el contenido del disco, y el hash de adquisición que guarda el propio E01 se compara solo.
- **Cookies con su valor.** Las cookies se muestran tal como están almacenadas: en texto si el navegador las guardó así, o en hexadecimal si están cifradas (no se descifran). Aparecen en la pestaña, el árbol, el CSV y el anexo 10.2 del informe.
- **Recuperación de lo eliminado.** Se leen los archivos de navegador borrados del sistema de archivos y se buscan registros borrados dentro de las bases SQLite de Chrome y Firefox (espacio libre, archivos `-wal` y `-journal`). Cada registro indica su condición: Presente, Archivo eliminado o Recuperado del espacio libre. El informe los lista en la sección 7.3.
- **Más artefactos.** Autocompletado de formularios (Chrome y Firefox), extensiones instaladas (Chrome y Firefox) e historial de Safari. Tienen pestañas propias, entran en las conclusiones y en las secciones 6.4 y 6.5 del informe.
- **Cadena de custodia.** Campo opcional de hash de adquisición en la etapa 3, con comparación contra el calculado y aviso si no coincide. Un registro de auditoría con hora UTC anota cada acción (caso, imagen, huellas, análisis, exportaciones) y sale en el anexo 10.5 del informe.
- **Informe.** Nuevas secciones 6.4, 6.5, 7.3 y los anexos 10.2 a 10.5. La metodología explica la recuperación de eliminados y el tratamiento de las cookies.

### Correcciones

- En la tabla de archivos extraídos y en "Exportar archivo original", el SHA-256 de cada archivo podía corresponder al archivo anterior, lo que daba una discrepancia falsa al exportar. Ahora cada archivo lleva su propio hash.
- La zona horaria no se detectaba en el registro de Windows 7 y se usaba UTC; ahora se lee.
- La lista de usuarios incluía nombres que no eran usuarios (por ejemplo `desktop.ini` o carpetas de un sitio web dentro del disco).
- La recuperación descarta direcciones y títulos con caracteres inválidos para no mostrar registros corruptos.
- Un E01 dañado o incompleto muestra un mensaje claro en lugar del error interno de la biblioteca.

### Pruebas

- Imagen pública del NIST (CFReDS, Data Leakage Case): disco NTFS de 20 GB con Windows 7 y Chrome, analizado completo en unos 2,5 minutos.
- E01 real hecho con FTK Imager (NIST, RM#1): el hash calculado coincide con el que guarda el archivo.
- Imagen FAT16 sintética en formato `.dd` y `.E01`: ambos formatos dan resultados idénticos.

### Límites conocidos

- No se lee Internet Explorer ni Edge antiguo (formato ESE).
- La recuperación de registros borrados es parcial y heurística: conserva dirección, título y última visita.
- No hay soporte para el formato Ex01.

## 2.0.0 (2026-12-08)

Nueva aplicación de seis etapas (datos del caso, imagen forense, integridad, análisis web, árbol de navegación e informe), con filtros, cronología, conclusiones por secciones, informe PDF de diez secciones, zona horaria detectada de la imagen, instalador para Windows y manuales.

## 1.0.0 (2026-12-04)

Primera versión del proyecto.

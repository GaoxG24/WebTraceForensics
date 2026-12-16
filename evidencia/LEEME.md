# Evidencia

| Archivo | Qué es |
|---|---|
| `imagen_navegacion.E01` | Imagen sintética pequeña (datos inventados) para probar la herramienta sin descargar nada. |
| `informe_CASO-2026-014.pdf` | Informe del caso `CASO-2026-014`, hecho con la imagen del NIST descrita abajo. |
| `informe_CASO-2026-015.pdf` | Informe del caso `CASO-2026-015`, hecho con `imagen_navegacion.E01`. |
| `SHA256.txt` | Hashes de las imágenes y de las partes descargables del NIST. |

## Imagen del NIST del caso CASO-2026-014

Es la imagen pública **Data Leakage Case** del proyecto CFReDS del NIST (Instituto Nacional de Estándares y Tecnología de EE. UU.): el disco de un computador con Windows 7, NTFS, de 20 GB, con Chrome e Internet Explorer. Los datos de la imagen son ficticios. Página del caso: <https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html>

No está en el repositorio por su tamaño. Para repetir el análisis:

1. Descargue las tres partes (5,2 GB en total) en una misma carpeta vacía:
   - <https://cfreds-archive.nist.gov/data_leakage_case/images/pc/cfreds_2015_data_leakage_pc.7z.001>
   - <https://cfreds-archive.nist.gov/data_leakage_case/images/pc/cfreds_2015_data_leakage_pc.7z.002>
   - <https://cfreds-archive.nist.gov/data_leakage_case/images/pc/cfreds_2015_data_leakage_pc.7z.003>

   En PowerShell, cada una se baja con `curl.exe -L -O <enlace>`.
2. Compruebe cada parte con `Get-FileHash -Algorithm SHA1` y compare con `SHA256.txt`.
3. Descomprima solo la primera con [7-Zip](https://www.7-zip.org/): queda `cfreds_2015_data_leakage_pc.dd` (20 GB libres).
4. En WebTraceForensics elija el tipo de evidencia `.dd` y esa imagen. Su SHA-256 debe coincidir con `SHA256.txt`.

El análisis completo tarda unos cinco minutos (huellas y análisis) y da 416 visitas a 72 sitios, 55 búsquedas, 4 descargas y 590 cookies de Chrome e Internet Explorer. Las descargas de Eraser y CCleaner aparecen como "Archivo descargado ya no existe". El contraste con Autopsy está en [docs/CORRELACION.md](../docs/CORRELACION.md).

El NIST publica otras imágenes del mismo caso (por ejemplo, tres medios removibles) en la misma página.

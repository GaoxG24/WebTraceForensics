FILAS = 1000

OBJETO = (
    "Identificar, extraer, correlacionar y documentar la actividad de navegación web contenida en la imagen "
    "forense indicada, preservando la integridad de la evidencia."
)

ALCANCE = (
    "Se analizan el historial, las búsquedas, las descargas, las cookies, el autocompletado de formularios y las "
    "extensiones de los navegadores basados en Chromium, de Firefox y de Safari presentes en la imagen. De "
    "Internet Explorer se leen el historial y las descargas (WebCacheV01.dat) y las cookies; no se lee el "
    "formato antiguo index.dat.",
    "Los valores de las cookies se muestran tal como están almacenados. Los valores cifrados se muestran en "
    "hexadecimal y no se descifran. No se descifran contraseñas.",
    "Los registros eliminados se buscan en el espacio libre de las bases SQLite, en sus archivos WAL y journal y "
    "en los archivos eliminados cuyo sistema de archivos aún conserva la entrada. También se señalan las "
    "descargas cuyo archivo ya no está en su carpeta. Un registro recuperado del "
    "espacio libre es parcial: conserva la URL, el título y la última visita, y se marca como recuperado.",
    "Un registro de navegación acredita la actividad de un perfil del navegador; por sí solo no identifica a la "
    "persona que la realizó.",
)

METODOLOGIA = (
    (
        "Preservación",
        "Cálculo de MD5, SHA-1 y SHA-256 de la imagen forense antes de analizarla y comprobación al finalizar.",
    ),
    (
        "Extracción",
        "Lectura de la imagen en solo lectura con The Sleuth Kit. Los artefactos se extraen a copias "
        "temporales que se eliminan al terminar.",
    ),
    (
        "Análisis",
        "Lectura de las bases SQLite de Chromium, Firefox y Safari, incluidos sus archivos WAL y journal, y de "
        "la base ESE y las cookies de Internet Explorer, "
        "recuperación de registros eliminados y contraste del historial de Chromium con pyhindsight.",
    ),
    (
        "Correlación",
        "Conversión de las fechas a la zona horaria detectada en la imagen y relación de cada sitio con sus visitas, búsquedas, descargas y "
        "cookies. Cada fecha indica su diferencia con UTC.",
    ),
    (
        "Documentación",
        "Generación de este informe con resultados, gráficas, conclusiones y anexos.",
    ),
)

REFERENCIA = (
    "Como referencia se toman las fases de NIST SP 800-86 y las pautas de preservación de evidencia digital "
    "de ISO/IEC 27037."
)

BITACORA = (
    "Registro del procesamiento: incidencias de lectura de la imagen, recuperación de registros eliminados y "
    "contraste de resultados con una segunda herramienta."
)

FIGURAS = {
    "sitios": "Sitios más visitados",
    "horas": "Distribución de la actividad por hora del día",
    "dias": "Visitas, búsquedas y descargas por día",
    "semana": "Concentración de la actividad por día de la semana y hora",
    "navegadores": "Reparto de las visitas por navegador",
    "motores": "Búsquedas por motor",
    "descargas": "Descargas por sitio de origen",
    "cookies": "Cookies por categoría",
}

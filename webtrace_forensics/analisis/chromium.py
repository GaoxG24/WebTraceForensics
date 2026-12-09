from __future__ import annotations

from pathlib import Path

from webtrace_forensics.analisis import busquedas, fechas, lector
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto

TRANSICIONES = (
    "link", "typed", "auto_bookmark", "auto_subframe", "manual_subframe", "generated",
    "auto_toplevel", "form_submit", "reload", "keyword", "keyword_generated",
)
RIESGOS = {
    1: "Archivo peligroso",
    2: "URL peligrosa",
    3: "Contenido peligroso",
    4: "Posiblemente peligroso",
    5: "Contenido poco común",
    6: "Peligroso aceptado por el usuario",
    7: "Servidor peligroso",
    8: "Software no deseado",
}
ESTADOS = {0: "En curso", 1: "Completa", 2: "Cancelada", 3: "Interrumpida", 4: "Interrumpida"}


def transicion(valor: object) -> str:
    codigo = fechas.entero(valor) & 0xFF
    return TRANSICIONES[codigo] if codigo < len(TRANSICIONES) else str(codigo)


def historial(art: Artefacto, datos: Datos) -> None:
    with lector.abrir(Path(art.copia)) as con:
        presentes = lector.tablas(con)
        if "urls" not in presentes:
            return
        if "visits" in presentes:
            consulta = """
                SELECT u.url, u.title, u.visit_count, u.typed_count, v.visit_time, v.transition
                FROM visits v JOIN urls u ON v.url = u.id
            """
            for fila in con.execute(consulta):
                datos.visita(
                    art,
                    fechas.webkit(fila["visit_time"]),
                    fila["url"] or "",
                    fila["title"] or "",
                    fechas.entero(fila["visit_count"]),
                    fechas.entero(fila["typed_count"]),
                    transicion(fila["transition"]),
                )
        if "keyword_search_terms" in presentes:
            consulta = """
                SELECT k.term, u.url, u.last_visit_time
                FROM keyword_search_terms k JOIN urls u ON k.url_id = u.id
            """
            for fila in con.execute(consulta):
                url = fila["url"] or ""
                termino = (fila["term"] or "").strip()
                if termino and not datos.vista(art, url):
                    hallada = busquedas.buscar(url)
                    motor = hallada[0] if hallada else busquedas.dominio(url) or "Barra de direcciones"
                    datos.busqueda(art, fechas.webkit(fila["last_visit_time"]), motor, termino, url)
        if "downloads" in presentes:
            descargas(art, datos, con, presentes)


def descargas(art: Artefacto, datos: Datos, con, presentes: set[str]) -> None:
    cadenas: dict[int, str] = {}
    if "downloads_url_chains" in presentes:
        for fila in con.execute("SELECT id, url FROM downloads_url_chains ORDER BY chain_index DESC"):
            cadenas.setdefault(fila["id"], fila["url"] or "")
    columnas = (
        "id", "target_path", "current_path", "tab_url", "site_url", "referrer",
        "start_time", "state", "danger_type", "total_bytes",
    )
    for fila in lector.filas(con, "downloads", columnas):
        url = cadenas.get(fila.get("id")) or fila.get("tab_url") or fila.get("site_url") or fila.get("referrer")
        estado = fechas.entero(fila.get("state"))
        datos.descarga(
            art,
            fechas.webkit(fila.get("start_time")),
            fila.get("target_path") or fila.get("current_path") or "",
            url or "",
            fechas.entero(fila.get("total_bytes")),
            ESTADOS.get(estado, str(estado)),
            RIESGOS.get(fechas.entero(fila.get("danger_type")), "Sin aviso"),
            fila.get("tab_url") or fila.get("referrer") or "",
        )


def cookies(art: Artefacto, datos: Datos) -> None:
    columnas = (
        "host_key", "name", "path", "creation_utc", "last_access_utc",
        "expires_utc", "is_secure", "is_httponly",
    )
    with lector.abrir(Path(art.copia)) as con:
        if "cookies" not in lector.tablas(con):
            return
        for fila in lector.filas(con, "cookies", columnas):
            datos.cookie(
                art,
                fechas.webkit(fila.get("creation_utc")),
                fechas.webkit(fila.get("last_access_utc")),
                fechas.webkit(fila.get("expires_utc")),
                fila.get("host_key") or "",
                fila.get("name") or "",
                fila.get("path") or "/",
                bool(fila.get("is_secure")),
                bool(fila.get("is_httponly")),
            )

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

from webtrace_forensics.analisis import fechas, lector
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto

TRANSICIONES = {
    1: "link", 2: "typed", 3: "bookmark", 4: "embed", 5: "redirect_perm",
    6: "redirect_temp", 7: "download", 8: "framed_link", 9: "reload",
}


def historial(art: Artefacto, datos: Datos) -> None:
    with lector.abrir(Path(art.copia)) as con:
        presentes = lector.tablas(con)
        if "moz_places" not in presentes:
            return
        if "moz_historyvisits" in presentes:
            consulta = """
                SELECT p.url, p.title, p.visit_count, p.typed, v.visit_date, v.visit_type
                FROM moz_historyvisits v JOIN moz_places p ON v.place_id = p.id
            """
            for fila in con.execute(consulta):
                tipo = fechas.entero(fila["visit_type"])
                datos.visita(
                    art,
                    fechas.unix(fila["visit_date"]),
                    fila["url"] or "",
                    fila["title"] or "",
                    fechas.entero(fila["visit_count"]),
                    fechas.entero(fila["typed"]),
                    TRANSICIONES.get(tipo, str(tipo)),
                )
        if "moz_inputhistory" in presentes:
            consulta = """
                SELECT i.input, p.url, p.last_visit_date
                FROM moz_inputhistory i JOIN moz_places p ON i.place_id = p.id
            """
            for fila in con.execute(consulta):
                texto = (fila["input"] or "").strip()
                if texto:
                    datos.busqueda(
                        art, fechas.unix(fila["last_visit_date"]), "Barra de direcciones",
                        texto, fila["url"] or "",
                    )
        if {"moz_annos", "moz_anno_attributes"} <= presentes:
            descargas(art, datos, con)


def descargas(art: Artefacto, datos: Datos, con) -> None:
    consulta = """
        SELECT a.place_id, p.url, a.content, a.dateAdded, t.name
        FROM moz_annos a
        JOIN moz_anno_attributes t ON a.anno_attribute_id = t.id
        JOIN moz_places p ON a.place_id = p.id
        WHERE t.name LIKE 'downloads/%'
    """
    grupos: dict[int, dict] = {}
    for fila in con.execute(consulta):
        grupo = grupos.setdefault(fila["place_id"], {"url": fila["url"] or "", "fecha": fila["dateAdded"]})
        grupo[fila["name"]] = fila["content"]
    for grupo in grupos.values():
        destino = unquote(str(grupo.get("downloads/destinationFileURI", "")))
        destino = destino.removeprefix("file:///").removeprefix("file://")
        try:
            tamano = fechas.entero(json.loads(grupo.get("downloads/metaData", "{}")).get("fileSize"))
        except (ValueError, TypeError, AttributeError):
            tamano = 0
        datos.descarga(art, fechas.unix(grupo["fecha"]), destino or grupo["url"], grupo["url"], tamano)


def cookies(art: Artefacto, datos: Datos) -> None:
    columnas = (
        "host", "name", "path", "creationTime", "lastAccessed", "expiry", "isSecure", "isHttpOnly", "value",
    )
    with lector.abrir(Path(art.copia)) as con:
        if "moz_cookies" not in lector.tablas(con):
            return
        for fila in lector.filas(con, "moz_cookies", columnas):
            datos.cookie(
                art,
                fechas.unix(fila.get("creationTime")),
                fechas.unix(fila.get("lastAccessed")),
                fechas.unix(fila.get("expiry")),
                fila.get("host") or "",
                fila.get("name") or "",
                fila.get("path") or "/",
                bool(fila.get("isSecure")),
                bool(fila.get("isHttpOnly")),
                str(fila.get("value") or ""),
                "Texto" if fila.get("value") else "Vacío",
            )


def autocompletado(art: Artefacto, datos: Datos) -> None:
    columnas = ("fieldname", "value", "timesUsed", "firstUsed", "lastUsed")
    with lector.abrir(Path(art.copia)) as con:
        if "moz_formhistory" not in lector.tablas(con):
            return
        for fila in lector.filas(con, "moz_formhistory", columnas):
            primera = fechas.unix(fila.get("firstUsed"))
            ultima = fechas.unix(fila.get("lastUsed")) or primera
            datos.formulario(
                art, primera, ultima, fila.get("fieldname") or "", str(fila.get("value") or ""),
                fechas.entero(fila.get("timesUsed")),
            )


def extensiones(art: Artefacto, datos: Datos) -> None:
    contenido = json.loads(Path(art.copia).read_bytes().decode("utf-8", "replace"))
    for ficha in contenido.get("addons") or []:
        if not isinstance(ficha, dict) or ficha.get("type") != "extension":
            continue
        if str(ficha.get("location") or "").startswith("app-"):
            continue
        nombre = (ficha.get("defaultLocale") or {}).get("name") or ficha.get("id") or ""
        datos.extension(
            art, str(nombre), str(ficha.get("id") or ""), str(ficha.get("version") or ""),
            fechas.unix(ficha.get("installDate")), "Activa" if ficha.get("active") else "Desactivada",
        )

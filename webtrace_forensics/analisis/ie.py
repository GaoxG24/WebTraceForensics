from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from webtrace_forensics.analisis import fechas
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto

VISITA = re.compile(r"Visited: [^@]*@(.+)", re.DOTALL)
UNIDAD = re.compile(r"[A-Za-z]:\\")
CADENA = re.compile(r"[^\x00-\x1f]{4,}")
FIN = re.compile(r"(?m)^\*\r?$\n?")
SEGURA = 0x1
SOLO_HTTP = 0x2000


def filetime(valor: int) -> int:
    return fechas.acotar(valor // 10 - fechas.DESFASE) if valor > 0 else 0


def crudo(registro, indice: int) -> bytes:
    if registro.is_long_value(indice):
        return registro.get_value_data_as_long_value(indice).get_data() or b""
    return registro.get_value_data(indice) or b""


def texto(registro, indice: int) -> str:
    if registro.is_long_value(indice):
        return registro.get_value_data_as_long_value(indice).get_data_as_string() or ""
    return registro.get_value_data_as_string(indice) or ""


def numero(registro, indice: int) -> int:
    return int.from_bytes(crudo(registro, indice), "little")


def columnas(tabla) -> dict[str, int]:
    return {columna.name: indice for indice, columna in enumerate(tabla.columns)}


def contenedores(archivo) -> Iterator[tuple[str, object]]:
    tablas = {tabla.name: tabla for tabla in archivo.tables}
    indice = tablas.get("Containers")
    if indice is None:
        return
    campos = columnas(indice)
    for ficha in indice.records:
        tabla = tablas.get(f"Container_{numero(ficha, campos['ContainerId'])}")
        if tabla is not None:
            yield texto(ficha, campos["Name"]).rstrip("\x00"), tabla


def visitas(art: Artefacto, datos: Datos, tabla, vistas: set) -> None:
    campos = columnas(tabla)
    for registro in tabla.records:
        hallado = VISITA.match(texto(registro, campos["Url"]).rstrip("\x00"))
        if not hallado:
            continue
        url = hallado[1]
        us = filetime(numero(registro, campos["AccessedTime"]))
        if (url, us) in vistas:
            continue
        vistas.add((url, us))
        datos.visita(
            art, us, url, "", numero(registro, campos["AccessCount"]), 0, "N/D", "WebCache (ESE)"
        )


def descargas(art: Artefacto, datos: Datos, tabla, vistas: set) -> None:
    campos = columnas(tabla)
    for registro in tabla.records:
        cadenas = CADENA.findall(crudo(registro, campos["ResponseHeaders"]).decode("utf-16le", "replace"))
        rutas = [cadena for cadena in cadenas if UNIDAD.match(cadena)]
        webs = [cadena for cadena in cadenas if cadena.startswith(("http://", "https://", "ftp://"))]
        if not rutas or not webs or (rutas[-1], webs[-1]) in vistas:
            continue
        vistas.add((rutas[-1], webs[-1]))
        datos.descarga(
            art, filetime(numero(registro, campos["AccessedTime"])), rutas[-1], webs[-1], pagina=webs[0]
        )


def webcache(art: Artefacto, datos: Datos) -> None:
    import pyesedb

    archivo = pyesedb.file()
    archivo.open(art.copia)
    try:
        recorridas: set = set()
        bajadas: set = set()
        for nombre, tabla in contenedores(archivo):
            if nombre == "History":
                visitas(art, datos, tabla, recorridas)
            elif nombre == "iedownload":
                descargas(art, datos, tabla, bajadas)
    finally:
        archivo.close()


def cookies(art: Artefacto, datos: Datos) -> None:
    contenido = Path(art.copia).read_bytes().decode("utf-8", "replace")
    for bloque in FIN.split(contenido):
        lineas = bloque.splitlines()
        if len(lineas) < 8:
            continue
        nombre, valor, sitio, *cifras = lineas[:8]
        if not all(cifra.isdigit() for cifra in cifras):
            continue
        banderas, bajo_expira, alto_expira, bajo_creada, alto_creada = (int(cifra) for cifra in cifras)
        host, _, ruta = sitio.partition("/")
        datos.cookie(
            art,
            filetime(bajo_creada + (alto_creada << 32)),
            0,
            filetime(bajo_expira + (alto_expira << 32)),
            host,
            nombre,
            f"/{ruta}",
            bool(banderas & SEGURA),
            bool(banderas & SOLO_HTTP),
            valor,
            "Texto" if valor else "Vacío",
        )

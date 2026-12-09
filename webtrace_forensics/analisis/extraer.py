from __future__ import annotations

import sqlite3
from pathlib import Path

from webtrace_forensics.analisis import chromium, firefox, hindsight
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto

LECTORES = {
    "history": chromium.historial,
    "cookies": chromium.cookies,
    "places.sqlite": firefox.historial,
    "cookies.sqlite": firefox.cookies,
}


def extraer(artefactos: list[Artefacto], zona: str) -> Datos:
    datos = Datos(zona=zona)
    for art in artefactos:
        leer = LECTORES.get(Path(art.copia).name.lower())
        if not leer:
            continue
        try:
            leer(art, datos)
        except (sqlite3.Error, OSError, ValueError, TypeError) as error:
            datos.bitacora.append(f"Error leyendo {art.origen}: {error}")
    hindsight.cruzar(artefactos, datos)
    for lista in (datos.visitas, datos.busquedas, datos.descargas):
        lista.sort(key=lambda registro: registro.us)
    return datos

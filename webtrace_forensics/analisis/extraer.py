from __future__ import annotations

import sqlite3
from pathlib import Path

from webtrace_forensics.analisis import chromium, firefox, hindsight, recuperar, safari
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto

LECTORES = {
    "history": (chromium.historial, lambda art, datos: recuperar.tallar(art, datos, "chromium")),
    "cookies": (chromium.cookies,),
    "web data": (chromium.autocompletado,),
    "preferences": (chromium.extensiones,),
    "secure preferences": (chromium.extensiones,),
    "places.sqlite": (firefox.historial, lambda art, datos: recuperar.tallar(art, datos, "firefox")),
    "cookies.sqlite": (firefox.cookies,),
    "formhistory.sqlite": (firefox.autocompletado,),
    "extensions.json": (firefox.extensiones,),
    "history.db": (safari.historial,),
}


def extraer(artefactos: list[Artefacto], zona: str) -> Datos:
    datos = Datos(zona=zona)
    for art in artefactos:
        for leer in LECTORES.get(Path(art.copia).name.lower(), ()):
            try:
                leer(art, datos)
            except (sqlite3.Error, OSError, ValueError, TypeError, AttributeError) as error:
                datos.bitacora.append(f"Error leyendo {art.origen}: {error}")
    hindsight.cruzar(artefactos, datos)
    for lista in (datos.visitas, datos.busquedas, datos.descargas):
        lista.sort(key=lambda registro: registro.us)
    return datos

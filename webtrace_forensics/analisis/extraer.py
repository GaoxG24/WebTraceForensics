from __future__ import annotations

import sqlite3
from pathlib import Path

from webtrace_forensics.analisis import chromium, copias, firefox, hindsight, ie, recuperar, safari
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto
from webtrace_forensics.nucleo.rutas import COOKIES_IE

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
    "webcachev01.dat": (ie.webcache,),
}


def extraer(artefactos: list[Artefacto], zona: str) -> Datos:
    datos = Datos(zona=zona)
    artefactos = sorted(artefactos, key=lambda art: bool(copias.separar(art.perfil)[1]))
    for art in artefactos:
        lectores = LECTORES.get(Path(art.copia).name.lower(), ())
        if art.tipo.startswith(COOKIES_IE):
            lectores = (ie.cookies,)
        for leer in lectores:
            try:
                leer(art, datos)
            except (sqlite3.Error, OSError, ValueError, TypeError, AttributeError) as error:
                datos.bitacora.append(f"Error leyendo {art.origen}: {error}")
    hindsight.cruzar(artefactos, datos)
    copias.depurar(datos)
    for lista in (datos.visitas, datos.busquedas, datos.descargas):
        lista.sort(key=lambda registro: registro.us)
    return datos

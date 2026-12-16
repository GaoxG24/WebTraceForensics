from __future__ import annotations

from webtrace_forensics.analisis import ie
from webtrace_forensics.modelos import AUSENTE, PRESENTE, Descarga
from webtrace_forensics.nucleo import rutas


def revisar(descargas: list[Descarga], archivos: set[str]) -> None:
    carpetas = {ruta.rsplit("/", 1)[0] for ruta in archivos if "/" in ruta}
    for descarga in descargas:
        if descarga.condicion != PRESENTE or not ie.UNIDAD.match(descarga.destino):
            continue
        ruta = "/".join(rutas.partes(descarga.destino)[1:]).lower()
        if "/" in ruta and ruta.rsplit("/", 1)[0] in carpetas and ruta not in archivos:
            descarga.condicion = AUSENTE

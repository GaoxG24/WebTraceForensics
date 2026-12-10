from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from webtrace_forensics.modelos import Hash
from webtrace_forensics.nucleo import ewf

BLOQUE = 1024 * 1024
ALGORITMOS = {32: ("md5", "MD5"), 40: ("sha1", "SHA-1"), 64: ("sha256", "SHA-256")}
VALIDO = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")


def leer(ruta: Path) -> Iterator[bytes]:
    if ewf.es(ruta):
        yield from ewf.bloques(ruta)
        return
    with ruta.open("rb") as origen:
        while bloque := origen.read(BLOQUE):
            yield bloque


def calcular(
    ruta: Path, rol: str, nota: str = "", avance: Callable[[int], None] | None = None
) -> Hash:
    sumas = (hashlib.md5(), hashlib.sha1(), hashlib.sha256())
    previsto = max(ewf.tamano(ruta) if ewf.es(ruta) else ruta.stat().st_size, 1)
    total = 0
    marca = -1
    for bloque in leer(ruta):
        total += len(bloque)
        for suma in sumas:
            suma.update(bloque)
        porcentaje = min(100, total * 100 // previsto)
        if avance and porcentaje != marca:
            marca = porcentaje
            avance(porcentaje)
    md5, sha1, sha256 = (suma.hexdigest() for suma in sumas)
    return Hash(ruta.name, str(ruta), total, md5, sha1, sha256, rol, nota=nota)


def revisar(registro: Hash, avance: Callable[[int], None] | None = None) -> None:
    try:
        nuevo = calcular(Path(registro.ruta), registro.rol, avance=avance)
    except OSError:
        registro.estado = "No verificable"
        registro.nota = "No se pudo volver a leer al finalizar"
        return
    igual = nuevo.sha256 == registro.sha256
    registro.estado = "Verificado" if igual else "Discrepancia"
    registro.nota = "Sin cambios al finalizar el análisis" if igual else "Cambió durante el análisis"


def valido(texto: str) -> bool:
    return bool(VALIDO.fullmatch(texto.strip().lower()))


def comparar(registro: Hash, declarado: str) -> None:
    valor = declarado.strip().lower()
    registro.declarado = valor
    if not valor:
        registro.coincidencia = ""
        return
    atributo, nombre = ALGORITMOS[len(valor)]
    igual = valor == getattr(registro, atributo)
    registro.coincidencia = f"{'Coincide' if igual else 'No coincide'} con el {nombre} calculado"

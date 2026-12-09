from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path

from webtrace_forensics.modelos import Hash

BLOQUE = 1024 * 1024


def calcular(
    ruta: Path, rol: str, nota: str = "", avance: Callable[[int], None] | None = None
) -> Hash:
    sumas = (hashlib.md5(), hashlib.sha1(), hashlib.sha256())
    previsto = max(ruta.stat().st_size, 1)
    total = 0
    marca = -1
    with ruta.open("rb") as origen:
        while bloque := origen.read(BLOQUE):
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

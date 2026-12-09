from __future__ import annotations

import csv
from pathlib import Path

FORMULAS = ("=", "+", "-", "@", "\t", "\r")


def neutro(valor: object) -> object:
    if isinstance(valor, str) and valor != "-" and valor.startswith(FORMULAS):
        return f"'{valor}"
    return valor


def guardar(ruta: Path, cabeceras: list[str], filas: list[list]) -> None:
    with ruta.open("w", newline="", encoding="utf-8-sig", errors="replace") as salida:
        escritor = csv.writer(salida)
        escritor.writerow(cabeceras)
        escritor.writerows([neutro(valor) for valor in fila] for fila in filas)

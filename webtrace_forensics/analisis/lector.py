from __future__ import annotations

import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from webtrace_forensics.nucleo.rutas import ANEXOS


def copiar(base: Path, destino: Path) -> Path:
    copia = destino / base.name
    shutil.copyfile(base, copia)
    for sufijo in ANEXOS:
        anexo = base.with_name(base.name + sufijo)
        if anexo.is_file():
            shutil.copyfile(anexo, destino / anexo.name)
    return copia


@contextmanager
def abrir(base: Path) -> Iterator[sqlite3.Connection]:
    with tempfile.TemporaryDirectory(prefix="wtf_db_", ignore_cleanup_errors=True) as temporal:
        conexion = sqlite3.connect(copiar(base, Path(temporal)))
        try:
            conexion.row_factory = sqlite3.Row
            conexion.text_factory = lambda crudo: crudo.decode("utf-8", "replace")
            conexion.execute("PRAGMA trusted_schema = OFF")
            conexion.execute("PRAGMA query_only = ON")
            yield conexion
        finally:
            conexion.close()


def tablas(conexion: sqlite3.Connection) -> set[str]:
    filas = conexion.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    return {fila[0].lower() for fila in filas}


def filas(conexion: sqlite3.Connection, tabla: str, deseadas: tuple[str, ...]) -> list[dict]:
    presentes = {fila[1].lower() for fila in conexion.execute(f"PRAGMA table_info({tabla})")}
    columnas = [c for c in deseadas if c.lower() in presentes]
    if not columnas:
        return []
    consulta = f"SELECT {', '.join(columnas)} FROM {tabla}"
    return [{c: fila[c] for c in columnas} for fila in conexion.execute(consulta)]

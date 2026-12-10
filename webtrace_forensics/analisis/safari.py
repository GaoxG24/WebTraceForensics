from __future__ import annotations

from pathlib import Path

from webtrace_forensics.analisis import fechas, lector
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto


def historial(art: Artefacto, datos: Datos) -> None:
    with lector.abrir(Path(art.copia)) as con:
        if not {"history_items", "history_visits"} <= lector.tablas(con):
            return
        consulta = """
            SELECT i.url, i.visit_count, v.visit_time, v.title
            FROM history_visits v JOIN history_items i ON v.history_item = i.id
        """
        for fila in con.execute(consulta):
            datos.visita(
                art, fechas.cocoa(fila["visit_time"]), fila["url"] or "", fila["title"] or "",
                fechas.entero(fila["visit_count"]),
            )

from __future__ import annotations

import gc
import tempfile
from pathlib import Path

from webtrace_forensics.analisis import fechas, lector
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Artefacto

SIN_DESCIFRADO = {"windows": 0, "mac": 0, "linux": 0}
MARGEN = (-1, 0, 1)


def analizar(art: Artefacto) -> list:
    from pyhindsight.analysis import AnalysisSession

    with tempfile.TemporaryDirectory(prefix="wtf_hs_", ignore_cleanup_errors=True) as temporal:
        perfil = Path(temporal) / "Default"
        trabajo = Path(temporal) / "temp"
        perfil.mkdir()
        trabajo.mkdir()
        lector.copiar(Path(art.copia), perfil)
        sesion = AnalysisSession(input_path=str(perfil), no_copy=False, temp_dir=str(trabajo))
        sesion.available_decrypts = dict(SIN_DESCIFRADO)
        elementos = list(sesion.parsed_artifacts) if sesion.run() else []
        del sesion
        gc.collect()
    return elementos


def abrir(datos: Datos, navegador: str, destino: str, us: int) -> bool:
    previas = [
        d for d in datos.descargas
        if d.navegador == navegador and d.destino.lower() == destino.lower() and d.us <= us
    ]
    if not previas:
        return False
    descarga = max(previas, key=lambda d: d.us)
    descarga.abierta = descarga.abierta or fechas.texto(us, datos.zona)
    return True


def cruzar(artefactos: list[Artefacto], datos: Datos) -> None:
    visitas = {(v.url, v.us // 1_000_000) for v in datos.visitas}
    descargas = {(d.archivo.lower(), d.us // 1_000_000) for d in datos.descargas}

    for art in artefactos:
        if Path(art.copia).name.lower() != "history":
            continue
        try:
            elementos = analizar(art)
        except Exception as error:
            datos.bitacora.append(f"pyhindsight omitió {art.origen}: {type(error).__name__}")
            continue
        datos.hindsight = True
        confirmados = nuevos = 0
        for elemento in elementos:
            clase = type(elemento).__name__
            momento = getattr(elemento, "timestamp", None)
            us = fechas.desde(momento) if hasattr(momento, "year") else 0
            url = str(getattr(elemento, "url", "") or "")
            segundo = us // 1_000_000
            if not us:
                continue
            if clase == "URLItem" and url:
                if any((url, segundo + m) in visitas for m in MARGEN):
                    confirmados += 1
                    continue
                visitas.add((url, segundo))
                datos.visita(art, us, url, str(getattr(elemento, "title", "") or ""), fuente="pyhindsight")
                nuevos += 1
            elif clase == "DownloadItem":
                destino = str(
                    getattr(elemento, "target_path", "") or getattr(elemento, "full_path", "") or ""
                )
                if "opened" in str(getattr(elemento, "row_type", "")) and abrir(datos, art.navegador, destino, us):
                    confirmados += 1
                    continue
                nombre = destino.replace("\\", "/").rsplit("/", 1)[-1].lower() or "desconocido"
                if any((nombre, segundo + m) in descargas for m in MARGEN):
                    confirmados += 1
                    continue
                descargas.add((nombre, segundo))
                datos.descarga(art, us, destino, url)
                nuevos += 1
        datos.bitacora.append(
            f"pyhindsight en {art.navegador} ({art.perfil}): {confirmados} registro(s) confirmados "
            f"y {nuevos} adicionales."
        )

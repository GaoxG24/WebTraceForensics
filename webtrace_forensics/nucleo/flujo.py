from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Callable
from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from platform import python_version

from webtrace_forensics import __version__
from webtrace_forensics.analisis import conclusiones, cronologia, descargados, extraer
from webtrace_forensics.informe import graficos
from webtrace_forensics.modelos import Caso, Hash, Resultado
from webtrace_forensics.nucleo import ewf, huellas, imagen, zona

Avance = Callable[[int, str], None]


def instalada(paquete: str) -> str:
    try:
        return version(paquete)
    except PackageNotFoundError:
        return "N/D"


def herramientas(hindsight: bool, registro: bool, e01: bool, ese: bool) -> list[tuple[str, str, str]]:
    lista = [
        ("WebTraceForensics", __version__, "Extracción, correlación, cronología e informe"),
        ("Python", python_version(), "Lenguaje de ejecución"),
        ("The Sleuth Kit (pytsk3)", instalada("pytsk3"), "Lectura de la imagen forense"),
        ("SQLite", sqlite3.sqlite_version, "Lectura de las bases de datos de los navegadores"),
        (
            "Recuperación en espacio libre", __version__,
            "Tallado de registros eliminados en las bases SQLite y en sus archivos WAL y journal",
        ),
    ]
    if ese:
        lista.append(("libesedb (pyesedb)", instalada("libesedb-python"), "Lectura de las bases de Internet Explorer"))
    if e01:
        lista.append(("libewf (pyewf)", instalada("libewf-python"), "Lectura de imágenes en formato E01"))
    if registro:
        lista += [
            ("regipy", instalada("regipy"), "Lectura de la zona horaria en el registro de Windows"),
            ("tzlocal", instalada("tzlocal"), "Equivalencia de las zonas horarias de Windows"),
        ]
    if hindsight:
        lista.append(("pyhindsight", instalada("pyhindsight"), "Contraste del historial de Chromium"))
    return lista + [
        ("Matplotlib", instalada("matplotlib"), "Gráficas"),
        ("ReportLab", instalada("reportlab"), "Generación del PDF"),
    ]


def resguardar(origen: Path, avance: Avance) -> Hash:
    imagen.admitir(origen)
    mensaje = "Calculando MD5, SHA-1 y SHA-256 de la imagen..."
    nota = "Contenido del disco almacenado en el E01" if ewf.es(origen) else ""
    huella = huellas.calcular(origen.resolve(), "Imagen original", nota, avance=lambda p: avance(p, mensaje))
    if ewf.es(origen) and (guardado := ewf.almacenado(origen)):
        huellas.comparar(huella, guardado)
    return huella


def analizar(caso: Caso, origen: Path, huella: Hash, avance: Avance) -> Resultado:
    with tempfile.TemporaryDirectory(prefix="wtf_copias_", ignore_cleanup_errors=True) as temporal:
        avance(10, "Extrayendo los artefactos de la imagen...")
        evidencia, extraidos = imagen.leer(origen, Path(temporal))
        avance(40, "Analizando historial, búsquedas, descargas y cookies...")
        datos = extraer.extraer(evidencia.artefactos, evidencia.zona)
        descargados.revisar(datos.descargas, evidencia.archivos)

    original = replace(huella)
    huellas.revisar(original, lambda p: avance(55 + p // 4, "Verificando que la imagen no cambió..."))

    evidencia.bitacora += datos.bitacora
    avance(85, "Construyendo la cronología y relacionando los sitios...")
    eventos, resumen = cronologia.resumir(datos, evidencia.zona)
    resultado = Resultado(
        caso=caso,
        evidencia=evidencia,
        hashes=[original, *extraidos],
        visitas=datos.visitas,
        busquedas=datos.busquedas,
        descargas=datos.descargas,
        cookies=datos.cookies,
        autocompletado=datos.autocompletado,
        extensiones=datos.extensiones,
        cronologia=eventos,
        resumen=resumen,
        herramientas=herramientas(
            datos.hindsight, evidencia.zona_fuente == zona.REGISTRO, ewf.es(origen),
            any(art.copia.lower().endswith("webcachev01.dat") for art in evidencia.artefactos),
        ),
        conclusiones=conclusiones.concluir(datos, resumen, evidencia.zona_texto),
    )
    avance(95, "Generando gráficos...")
    resultado.graficos = graficos.generar(resultado)
    avance(100, "Análisis completado.")
    return resultado

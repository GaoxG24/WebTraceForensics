from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from itertools import groupby

from webtrace_forensics.analisis.datos import Datos

MARCA = re.compile(r"(.+) \(Snapshot (\d+(?:\.\d+)*)\)")


def separar(perfil: str) -> tuple[str, tuple[int, ...]]:
    hallado = MARCA.fullmatch(perfil)
    if not hallado:
        return perfil, ()
    return hallado[1], tuple(int(numero) for numero in hallado[2].split("."))


def version(registro) -> tuple[int, ...]:
    return separar(registro.perfil)[1]


def llaves(registro, claves: Callable) -> set[tuple]:
    origen = (registro.navegador, registro.usuario, separar(registro.perfil)[0])
    return {(*origen, *clave) for clave in claves(registro)}


def filtrar(registros: list, claves: Callable, conteo: Counter, previas: set = frozenset()) -> list:
    validos = [r for r in registros if not version(r)]
    vistas = set(previas).union(*(llaves(r, claves) for r in validos))
    for _, grupo in groupby(sorted(filter(version, registros), key=version, reverse=True), version):
        propios = []
        for registro in grupo:
            repetido = bool(llaves(registro, claves) & vistas)
            conteo[registro.navegador, registro.perfil, repetido] += 1
            if not repetido:
                propios.append(registro)
        vistas = vistas.union(*(llaves(r, claves) for r in propios))
        validos += propios
    return validos


def depurar(datos: Datos) -> None:
    conteo: Counter = Counter()
    visitadas = set().union(
        *(llaves(v, lambda v: [("url", v.url, v.us // 1_000_000)]) for v in datos.visitas if not version(v))
    )
    datos.visitas = filtrar(datos.visitas, lambda v: [(v.url, v.us)], conteo)
    datos.busquedas = filtrar(
        datos.busquedas,
        lambda b: [("texto", b.consulta.lower(), b.us // 1_000_000), ("url", b.url, b.us // 1_000_000)],
        conteo,
        visitadas,
    )
    datos.descargas = filtrar(datos.descargas, lambda d: [(d.destino.lower(), d.us)], conteo)
    datos.cookies = filtrar(datos.cookies, lambda c: [(c.host, c.nombre, c.ruta, c.creada)], conteo)
    datos.autocompletado = filtrar(datos.autocompletado, lambda a: [(a.campo, a.valor)], conteo)
    datos.extensiones = filtrar(datos.extensiones, lambda e: [(e.id,)], conteo)

    for navegador, perfil in sorted({clave[:2] for clave in conteo}):
        datos.bitacora.append(
            f"Copia de seguridad de {navegador} ({perfil}): se omitieron {conteo[navegador, perfil, True]} "
            f"registro(s) repetidos y {conteo[navegador, perfil, False]} solo existen en la copia."
        )

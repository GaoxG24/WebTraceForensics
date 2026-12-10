from __future__ import annotations

import mmap
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from webtrace_forensics.analisis import fechas
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import RECUPERADO, Artefacto
from webtrace_forensics.nucleo.rutas import ANEXOS

DIRECCION = re.compile(r"[\x21-\x7e]+")
ESQUEMA = re.compile(rb"(?:https?|ftp|file)://")
TAMANOS = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}
ENTEROS = (1, 2, 3, 4, 5, 6, 8, 9)
GUID = 37
FUENTE = "Tallado de SQLite"


def texto(tipo: int) -> bool:
    return tipo >= 13 and tipo % 2 == 1


def chromium(tipos: list[int]) -> bool:
    return (
        len(tipos) == 7 and tipos[0] == 0 and texto(tipos[1]) and texto(tipos[2])
        and all(t in ENTEROS for t in tipos[3:])
    )


def firefox(tipos: list[int]) -> bool:
    return (
        10 <= len(tipos) <= 24 and tipos[0] == 0 and texto(tipos[1]) and (tipos[2] == 0 or texto(tipos[2]))
        and tipos[4] in ENTEROS and tipos[9] == GUID
    )


@dataclass(frozen=True)
class Esquema:
    valido: object
    largos: range
    url: int
    titulo: int
    veces: int
    escritas: int
    fecha: int
    convertir: object
    previo: object = None


def fin_chromium(m: mmap.mmap, fin: int) -> bool:
    return fin >= 2 and m[fin - 2] == 6 and m[fin - 1] in (1, 8, 9)


CHROMIUM = Esquema(chromium, range(8, 16), 1, 2, 3, 4, 5, fechas.webkit, fin_chromium)
FIREFOX = Esquema(firefox, range(14, 40), 1, 2, 4, 6, 8, fechas.unix)


def varint(m: mmap.mmap, i: int) -> tuple[int, int] | None:
    valor = 0
    for n in range(9):
        if i + n >= len(m):
            return None
        byte = m[i + n]
        if n == 8:
            return (valor << 8) | byte, i + 9
        valor = (valor << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return valor, i + n + 1
    return None


def tamano(tipo: int) -> int:
    if tipo in TAMANOS:
        return TAMANOS[tipo]
    if tipo >= 12:
        return (tipo - 12) // 2 if tipo % 2 == 0 else (tipo - 13) // 2
    return -1


def cabecera(m: mmap.mmap, fin: int, largos: range) -> Iterator[list[int]]:
    for largo in largos:
        inicio = fin - largo
        if inicio < 0:
            return
        for salto in (1, 2):
            tipos: list[int] = [] if salto == 1 else [0]
            pos = inicio + salto
            while pos < fin:
                leido = varint(m, pos)
                if not leido:
                    break
                tipos.append(leido[0])
                pos = leido[1]
            if pos == fin and tipos:
                yield tipos


def valores(m: mmap.mmap, inicio: int, tipos: list[int]) -> list | None:
    pos = inicio
    lista: list = []
    for tipo in tipos:
        largo = tamano(tipo)
        if largo < 0 or pos + largo > len(m):
            return None
        crudo = m[pos:pos + largo]
        pos += largo
        if tipo in (1, 2, 3, 4, 5, 6):
            lista.append(int.from_bytes(crudo, "big", signed=True))
        elif tipo == 8:
            lista.append(0)
        elif tipo == 9:
            lista.append(1)
        elif tipo >= 13 and tipo % 2 == 1:
            try:
                lista.append(crudo.decode("utf-8"))
            except UnicodeDecodeError:
                return None
        else:
            lista.append(None)
    return lista


def registros(m: mmap.mmap, esquema: Esquema) -> Iterator[list]:
    for hallado in ESQUEMA.finditer(m):
        if esquema.previo and not esquema.previo(m, hallado.start()):
            continue
        for tipos in cabecera(m, hallado.start(), esquema.largos):
            if not esquema.valido(tipos):
                continue
            lista = valores(m, hallado.start(), tipos)
            if lista:
                yield lista
                break


def tallar(art: Artefacto, datos: Datos, navegador: str) -> None:
    esquema = FIREFOX if navegador == "firefox" else CHROMIUM
    base = Path(art.copia)
    vistos = {(v.navegador, v.perfil, v.usuario, v.url, v.us // 1_000_000) for v in datos.visitas}
    nuevos = 0
    for ruta in (base, *(base.with_name(base.name + sufijo) for sufijo in ANEXOS)):
        if not ruta.is_file() or not ruta.stat().st_size:
            continue
        with ruta.open("rb") as origen, mmap.mmap(origen.fileno(), 0, access=mmap.ACCESS_READ) as m:
            for lista in registros(m, esquema):
                us = esquema.convertir(lista[esquema.fecha])
                url = lista[esquema.url]
                titulo = lista[esquema.titulo] or ""
                if not DIRECCION.fullmatch(url) or any(ord(c) < 32 for c in titulo):
                    continue
                clave = (art.navegador, art.perfil, art.usuario, url, us // 1_000_000)
                if not us or clave in vistos:
                    continue
                vistos.add(clave)
                datos.visita(
                    art, us, url, titulo,
                    fechas.entero(lista[esquema.veces]), fechas.entero(lista[esquema.escritas]),
                    "N/D", FUENTE, RECUPERADO,
                )
                nuevos += 1
    if nuevos:
        datos.bitacora.append(
            f"Recuperación en el espacio libre de {art.origen}: {nuevos} registro(s) eliminados o antiguos."
        )

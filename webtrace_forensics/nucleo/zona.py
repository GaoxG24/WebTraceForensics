from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, available_timezones

import pytsk3
from regipy.registry import RegistryHive
from tzlocal.windows_tz import win_tz

REGISTRO = "Windows/System32/config/SYSTEM"
TEXTOS = ("etc/timezone", "etc/sysconfig/clock")
ENLACES = ("etc/localtime", "private/etc/localtime", "private/var/db/timezone/localtime")
LIMITE = 512 * 1024**2
BLOQUE = 1024 * 1024


def abrir(disco: pytsk3.FS_Info, ruta: str) -> pytsk3.File | None:
    try:
        entrada = disco.open(f"/{ruta}")
    except OSError:
        return None
    return entrada if entrada.info.meta else None


def contenido(entrada: pytsk3.File, limite: int) -> bytes:
    total = entrada.info.meta.size
    if entrada.info.meta.type != pytsk3.TSK_FS_META_TYPE_REG or not 0 < total <= limite:
        return b""
    datos = bytearray()
    try:
        while len(datos) < total:
            bloque = entrada.read_random(len(datos), min(BLOQUE, total - len(datos)))
            if not bloque:
                break
            datos += bloque
    except OSError:
        return b""
    return bytes(datos)


def registro(copia: Path) -> str:
    try:
        hive = RegistryHive(str(copia))
        actual = int(hive.get_key(r"\Select").get_value("Current") or 1)
        clave = hive.get_key(rf"\ControlSet{actual:03d}\Control\TimeZoneInformation")
        valor = clave.get_value("TimeZoneKeyName") or ""
        if isinstance(valor, bytes):
            valor = valor.decode("utf-16-le", "ignore")
        return str(valor).split("\x00")[0].strip()[:80]
    except Exception:
        return ""


def declarada(entrada: pytsk3.File) -> str:
    texto = contenido(entrada, 4096).decode("utf-8", "replace")
    if hallada := re.search(r'^\s*(?:ZONE\s*=\s*)?"?([A-Za-z]+(?:/[A-Za-z0-9_+\-]+)*)"?\s*$', texto, re.M):
        return hallada[1]
    return ""


def enlazada(entrada: pytsk3.File) -> str:
    destino = getattr(entrada.info.meta, "link", None) or contenido(entrada, 256)
    texto = destino.decode("utf-8", "replace") if isinstance(destino, bytes) else str(destino)
    hallada = re.search(r"zoneinfo/([A-Za-z0-9_+\-/]+)", texto)
    return hallada[1] if hallada else ""


def desfase(zona: str) -> str:
    anio = datetime.now().year
    marcas = (datetime(anio, mes, 1, tzinfo=ZoneInfo(zona)).strftime("%z") for mes in (1, 7))
    return " / ".join(dict.fromkeys(f"UTC{marca[:3]}:{marca[3:5]}" for marca in marcas))


def detectar(disco: pytsk3.FS_Info, carpeta: Path) -> tuple[str, str, str, Path | None] | None:
    if entrada := abrir(disco, REGISTRO):
        if datos := contenido(entrada, LIMITE):
            carpeta.mkdir(parents=True, exist_ok=True)
            copia = carpeta / "SYSTEM"
            copia.write_bytes(datos)
            nombre = registro(copia)
            if nombre in win_tz and win_tz[nombre] in available_timezones():
                zona = win_tz[nombre]
                return zona, f"{nombre} ({desfase(zona)})", REGISTRO, copia
    for rutas, leer in ((TEXTOS, declarada), (ENLACES, enlazada)):
        for ruta in rutas:
            if entrada := abrir(disco, ruta):
                nombre = leer(entrada)
                if nombre in available_timezones():
                    return nombre, f"{nombre} ({desfase(nombre)})", ruta, None
    return None

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

EPOCA = datetime(1970, 1, 1, tzinfo=timezone.utc)
DESFASE = 11_644_473_600 * 1_000_000


def entero(valor: object) -> int:
    try:
        return int(valor or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def acotar(us: int) -> int:
    try:
        anio = (EPOCA + timedelta(microseconds=us)).year
    except OverflowError:
        return 0
    return us if 1995 <= anio <= 2099 else 0


def unix(valor: object) -> int:
    numero = entero(valor)
    if numero <= 0:
        return 0
    if numero < 10**11:
        numero *= 10**6
    elif numero < 10**14:
        numero *= 10**3
    return acotar(numero)


def webkit(valor: object) -> int:
    numero = entero(valor)
    if numero <= 0:
        return 0
    if numero < 10**16:
        return unix(numero)
    return acotar(numero - DESFASE)


COCOA = 978_307_200


def cocoa(valor: object) -> int:
    try:
        return acotar(int((float(valor or 0) + COCOA) * 1_000_000))
    except (TypeError, ValueError, OverflowError):
        return 0


def desde(momento: datetime) -> int:
    if momento.tzinfo is None:
        momento = momento.replace(tzinfo=timezone.utc)
    return acotar((momento - EPOCA) // timedelta(microseconds=1))


FORMATO = "%Y-%m-%d %H:%M:%S %z"


def texto(us: int, zona: str) -> str:
    momento = local(us, zona)
    return momento.strftime(FORMATO) if momento else "-"


def leer(valor: str) -> int:
    try:
        return desde(datetime.strptime(valor, FORMATO))
    except ValueError:
        return 0


def local(us: int, zona: str) -> datetime | None:
    if us <= 0:
        return None
    return (EPOCA + timedelta(microseconds=us)).astimezone(ZoneInfo(zona))

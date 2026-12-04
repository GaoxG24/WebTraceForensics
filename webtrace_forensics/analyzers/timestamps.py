"""Utilidades de conversión forense de marcas temporales de navegadores."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def webkit_to_dt(webkit_us: int | float | None) -> datetime | None:
    """Convierte timestamp WebKit/FILETIME (microsegundos desde 1601-01-01 UTC) a datetime."""
    if not webkit_us:
        return None
    try:
        val = int(webkit_us)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    # Rango razonable: 1995..2099 en WebKit (~1.24e16 .. 1.57e16)
    if val < 10_000_000_000_000_000:
        # Podría venir ya en segundos/microsegundos Unix en bases híbridas
        return prtime_to_dt(val)
    try:
        dt = WEBKIT_EPOCH + timedelta(microseconds=val)
        if 1995 <= dt.year <= 2099:
            return dt
    except OverflowError:
        return None
    return None


def prtime_to_dt(prtime_us: int | float | None) -> datetime | None:
    """Convierte timestamp PRTime/Unix (microsegundos o milisegundos/segundos desde 1970) a datetime."""
    if not prtime_us:
        return None
    try:
        val = int(prtime_us)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    # Detectar escala automática: segundos (~1e9), ms (~1e12), us (~1e15)
    if val < 100_000_000_000:
        dt = UNIX_EPOCH + timedelta(seconds=val)
    elif val < 100_000_000_000_000:
        dt = UNIX_EPOCH + timedelta(milliseconds=val)
    else:
        dt = UNIX_EPOCH + timedelta(microseconds=val)
    if 1995 <= dt.year <= 2099:
        return dt
    return None


def dt_to_epoch_us(dt: datetime | None) -> int:
    if dt is None:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int((dt - UNIX_EPOCH).total_seconds() * 1_000_000)


def format_utc(epoch_us: int) -> str:
    if epoch_us <= 0:
        return "-"
    dt = UNIX_EPOCH + timedelta(microseconds=epoch_us)
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def epoch_hour(epoch_us: int) -> int | None:
    if epoch_us <= 0:
        return None
    return (UNIX_EPOCH + timedelta(microseconds=epoch_us)).hour


def epoch_date_str(epoch_us: int) -> str | None:
    if epoch_us <= 0:
        return None
    return (UNIX_EPOCH + timedelta(microseconds=epoch_us)).strftime("%Y-%m-%d")

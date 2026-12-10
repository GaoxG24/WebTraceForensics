from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pyewf
import pytsk3

BLOQUE = 1024 * 1024
HASHES = ("SHA256", "SHA1", "MD5")
DANADO = "La imagen E01 está dañada, incompleta o le faltan segmentos."


class Lector(pytsk3.Img_Info):
    def __init__(self, ruta: Path) -> None:
        self.ewf = pyewf.handle()
        try:
            self.ewf.open(pyewf.glob(str(ruta)))
        except OSError as error:
            raise RuntimeError(DANADO) from error
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def close(self) -> None:
        self.ewf.close()

    def read(self, desde: int, largo: int) -> bytes:
        try:
            self.ewf.seek(desde)
            return self.ewf.read(largo)
        except OSError as error:
            raise OSError(DANADO) from error

    def read_siguiente(self) -> bytes:
        try:
            return self.ewf.read(BLOQUE)
        except OSError as error:
            raise RuntimeError(DANADO) from error

    def get_size(self) -> int:
        return self.ewf.get_media_size()


def es(ruta: Path) -> bool:
    return ruta.suffix.lower() == ".e01"


def validar(ruta: Path) -> None:
    try:
        valida = pyewf.check_file_signature(str(ruta))
    except OSError:
        valida = False
    if not valida:
        raise RuntimeError("El archivo no es una imagen E01 válida.")


def abrir(ruta: Path) -> pytsk3.Img_Info:
    return Lector(ruta) if es(ruta) else pytsk3.Img_Info(str(ruta))


def tamano(ruta: Path) -> int:
    lector = Lector(ruta)
    try:
        return lector.get_size()
    finally:
        lector.close()


def bloques(ruta: Path) -> Iterator[bytes]:
    lector = Lector(ruta)
    try:
        while bloque := lector.read_siguiente():
            yield bloque
    finally:
        lector.close()


def almacenado(ruta: Path) -> str:
    lector = Lector(ruta)
    try:
        for nombre in HASHES:
            if valor := lector.ewf.get_hash_value(nombre):
                return valor.lower()
    finally:
        lector.close()
    return ""

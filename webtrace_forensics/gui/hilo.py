from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import QThread, Signal


class Hilo(QThread):
    avance = Signal(int, str)
    listo = Signal(object)
    fallo = Signal(str)

    def __init__(self, tarea: Callable, argumentos: tuple) -> None:
        super().__init__()
        self.tarea = tarea
        self.argumentos = argumentos

    def run(self) -> None:
        try:
            self.listo.emit(self.tarea(*self.argumentos, avance=self.avance.emit))
        except (OSError, ValueError, RuntimeError) as error:
            self.fallo.emit(str(error))
        except Exception as error:
            self.fallo.emit(f"Error inesperado ({type(error).__name__}). Revise la imagen.")

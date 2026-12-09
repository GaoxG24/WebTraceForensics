from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QWidget

from webtrace_forensics.gui import piezas


def estilar(pieza: QWidget, estado: str) -> None:
    pieza.setProperty("estado", estado)
    pieza.style().unpolish(pieza)
    pieza.style().polish(pieza)


class Linea(QFrame):
    def __init__(self, nombres: tuple[str, ...], ir: Callable[[int], None]) -> None:
        super().__init__()
        self.setObjectName("Linea")
        rejilla = QGridLayout(self)
        rejilla.setContentsMargins(24, 14, 24, 12)
        rejilla.setHorizontalSpacing(0)
        self.circulos = []
        self.nombres = []
        self.trazos = []
        centro = Qt.AlignmentFlag.AlignHCenter
        for indice, nombre in enumerate(nombres):
            circulo = piezas.boton(str(indice + 1), lambda i=indice: ir(i), "Circulo")
            circulo.setFixedSize(40, 40)
            rotulo = piezas.rotulo(nombre, "Paso")
            rotulo.setAlignment(Qt.AlignmentFlag.AlignCenter)
            rejilla.addWidget(circulo, 0, indice * 2, centro)
            rejilla.addWidget(rotulo, 1, indice * 2, centro)
            rejilla.setColumnMinimumWidth(indice * 2, 130)
            self.circulos.append(circulo)
            self.nombres.append(rotulo)
            if indice < len(nombres) - 1:
                trazo = QFrame()
                trazo.setObjectName("Trazo")
                trazo.setFixedHeight(4)
                rejilla.addWidget(trazo, 0, indice * 2 + 1)
                rejilla.setColumnStretch(indice * 2 + 1, 1)
                self.trazos.append(trazo)

    def marcar(self, actual: int, tope: int, ocupada: bool) -> None:
        for indice, circulo in enumerate(self.circulos):
            estado = "actual" if indice == actual else "hecho" if indice <= tope else "pendiente"
            circulo.setEnabled(indice <= tope and not ocupada)
            estilar(circulo, estado)
            estilar(self.nombres[indice], estado)
        for indice, trazo in enumerate(self.trazos):
            estilar(trazo, "hecho" if indice < tope else "pendiente")

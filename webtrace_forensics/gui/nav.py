from __future__ import annotations

from collections.abc import Callable

from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QProgressBar

from webtrace_forensics.gui import piezas


class Nav(QFrame):
    def __init__(self, atras: Callable[[], None], adelante: Callable[[], None]) -> None:
        super().__init__()
        self.setObjectName("Nav")
        fila = QHBoxLayout(self)
        fila.setContentsMargins(0, 0, 0, 0)
        self.atras = piezas.boton("Anterior", atras)
        self.mensaje = QLabel()
        self.mensaje.setWordWrap(True)
        self.barra = QProgressBar()
        self.barra.setFixedWidth(220)
        self.adelante = piezas.boton("Continuar", adelante, "PrimaryBtn")
        fila.addWidget(self.mensaje, 1)
        fila.addWidget(self.barra)
        fila.addWidget(self.atras)
        fila.addWidget(self.adelante)

    def ajustar(self, atras: bool, adelante: bool, ocupada: bool) -> None:
        self.mensaje.clear()
        self.atras.setVisible(atras)
        self.atras.setEnabled(not ocupada)
        self.adelante.setVisible(adelante)
        self.adelante.setEnabled(not ocupada)
        self.barra.setVisible(ocupada)

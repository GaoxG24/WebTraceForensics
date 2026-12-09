from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

from webtrace_forensics.gui import piezas
from webtrace_forensics.nucleo import imagen


class EtapaEvidencia(QWidget):
    def __init__(self, cambio: Callable[[], None]) -> None:
        super().__init__()
        self.cambio = cambio
        self.extension = ""
        marco, caja = piezas.tarjeta()
        caja.addWidget(piezas.rotulo("Imagen forense"))

        fila = QHBoxLayout()
        self.ruta = QLineEdit()
        self.ruta.setReadOnly(True)
        fila.addWidget(self.ruta, 1)
        fila.addWidget(piezas.boton("Elegir imagen", self.elegir, "PrimaryBtn"))
        caja.addLayout(fila)

        self.ficha = piezas.rotulo("", "Tenue")
        self.aviso = piezas.rotulo("", "Error")
        self.aviso.setWordWrap(True)
        caja.addWidget(self.ficha)
        caja.addWidget(self.aviso)
        self.hueco = QVBoxLayout()
        caja.addLayout(self.hueco)

        raiz = QVBoxLayout(self)
        raiz.addWidget(marco)
        raiz.addStretch()

    def fijar(self, extension: str) -> None:
        self.extension = extension
        self.aviso.setText("")

    def elegir(self) -> None:
        filtro = f"Imagen forense (*{self.extension})"
        ruta, _ = QFileDialog.getOpenFileName(self, "Seleccionar imagen forense", "", filtro)
        if ruta:
            self.cargar(Path(ruta))

    def revisar(self, ruta: Path) -> str:
        try:
            imagen.admitir(ruta)
        except (OSError, RuntimeError) as error:
            return str(error)
        if ruta.suffix.lower() != self.extension:
            return f"La imagen debe ser {self.extension}, como indicó en el tipo de evidencia."
        return ""

    def cargar(self, ruta: Path) -> None:
        self.ruta.setText(str(ruta))
        error = self.revisar(ruta)
        self.aviso.setText(error)
        self.ficha.setText("" if error else f"{ruta.name} · {ruta.stat().st_size:,} bytes")
        self.cambio()

    def validado(self) -> Path | None:
        if not self.ruta.text():
            self.aviso.setText("Seleccione la imagen forense para continuar.")
            return None
        ruta = Path(self.ruta.text())
        error = self.revisar(ruta)
        self.aviso.setText(error)
        return None if error else ruta

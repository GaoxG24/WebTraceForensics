from __future__ import annotations

from PySide6.QtWidgets import QFormLayout, QLineEdit, QVBoxLayout, QWidget

from webtrace_forensics.gui import piezas
from webtrace_forensics.modelos import Hash

CAMPOS = ("Archivo", "Tamaño", "MD5", "SHA-1", "SHA-256")


class EtapaHuellas(QWidget):
    def __init__(self) -> None:
        super().__init__()
        marco, caja = piezas.tarjeta()
        caja.addWidget(piezas.rotulo("Integridad de la imagen"))
        formulario = QFormLayout()
        formulario.setSpacing(10)
        self.campos = []
        for nombre in CAMPOS:
            campo = QLineEdit()
            campo.setReadOnly(True)
            formulario.addRow(nombre, campo)
            self.campos.append(campo)
        caja.addLayout(formulario)
        self.hueco = QVBoxLayout()
        caja.addLayout(self.hueco)
        raiz = QVBoxLayout(self)
        raiz.addWidget(marco)
        raiz.addStretch()

    def limpiar(self) -> None:
        for campo in self.campos:
            campo.clear()

    def mostrar(self, huella: Hash) -> None:
        valores = (huella.archivo, f"{huella.tamano:,} bytes", huella.md5, huella.sha1, huella.sha256)
        for campo, valor in zip(self.campos, valores):
            campo.setText(valor)
            campo.setCursorPosition(0)

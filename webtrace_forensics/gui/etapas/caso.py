from __future__ import annotations

from PySide6.QtCore import QDate, QRegularExpression
from PySide6.QtGui import QRegularExpressionValidator
from PySide6.QtWidgets import (
    QComboBox,
    QDateEdit,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from webtrace_forensics.gui import piezas
from webtrace_forensics.gui.linea import estilar
from webtrace_forensics.modelos import Caso
from webtrace_forensics.nucleo import caso as gestion
from webtrace_forensics.nucleo.imagen import EXTENSIONES


def linea(largo: int, patron: str = "") -> QLineEdit:
    campo = QLineEdit()
    campo.setMaxLength(largo)
    if patron:
        campo.setValidator(QRegularExpressionValidator(QRegularExpression(patron), campo))
    return campo


class EtapaCaso(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.numero = linea(40, r"[A-Za-z0-9 _./\-]*")
        self.nombre = linea(150)
        self.investigador = linea(80, r"[\p{L} .'\-]*")
        self.fecha = QDateEdit(QDate.currentDate())
        self.fecha.setCalendarPopup(True)
        self.fecha.setDisplayFormat("yyyy-MM-dd")
        self.fecha.setMaximumDate(QDate.currentDate())
        self.tipo = QComboBox()
        self.tipo.addItems(EXTENSIONES)
        self.tipo.setCurrentIndex(-1)
        self.descripcion = QPlainTextEdit()
        self.descripcion.setFixedHeight(90)
        self.observaciones = QPlainTextEdit()
        self.observaciones.setFixedHeight(90)

        marco, caja = piezas.tarjeta()
        caja.addWidget(piezas.rotulo("Datos del caso"))
        formulario = QFormLayout()
        formulario.setSpacing(8)
        self.campos = {}
        for clave, texto, campo in (
            ("numero", "Número de caso", self.numero),
            ("nombre", "Nombre del caso", self.nombre),
            ("investigador", "Investigador responsable", self.investigador),
            ("fecha", "Fecha del análisis", self.fecha),
            ("tipo", "Tipo de evidencia", self.tipo),
            ("descripcion", "Descripción del caso", self.descripcion),
            ("observaciones", "Observaciones", self.observaciones),
        ):
            grupo = QVBoxLayout()
            grupo.setSpacing(2)
            aviso = piezas.rotulo("", "Error")
            aviso.hide()
            grupo.addWidget(campo)
            grupo.addWidget(aviso)
            formulario.addRow(texto, grupo)
            self.campos[clave] = (campo, aviso)
        caja.addLayout(formulario)
        self.hueco = QVBoxLayout()
        caja.addLayout(self.hueco)

        self.numero.textChanged.connect(lambda _: self.marcar("numero", ""))
        self.nombre.textChanged.connect(lambda _: self.marcar("nombre", ""))
        self.investigador.textChanged.connect(lambda _: self.marcar("investigador", ""))
        self.tipo.currentIndexChanged.connect(lambda _: self.marcar("tipo", ""))
        self.descripcion.textChanged.connect(lambda: self.marcar("descripcion", ""))
        self.observaciones.textChanged.connect(lambda: self.marcar("observaciones", ""))

        raiz = QVBoxLayout(self)
        raiz.addWidget(marco)
        raiz.addStretch()

    def marcar(self, clave: str, mensaje: str) -> None:
        campo, aviso = self.campos[clave]
        aviso.setText(mensaje)
        aviso.setVisible(bool(mensaje))
        estilar(campo, "error" if mensaje else "")

    def actual(self) -> Caso:
        return Caso(
            numero=self.numero.text().strip(),
            nombre=self.nombre.text().strip(),
            investigador=self.investigador.text().strip(),
            fecha=self.fecha.date().toString("yyyy-MM-dd"),
            tipo=self.tipo.currentText() if self.tipo.currentIndex() >= 0 else "",
            descripcion=self.descripcion.toPlainText().strip(),
            observaciones=self.observaciones.toPlainText().strip(),
        )

    def validado(self) -> Caso | None:
        datos = self.actual()
        errores = gestion.validar(datos)
        for clave in self.campos:
            self.marcar(clave, errores.get(clave, ""))
        return None if errores else datos

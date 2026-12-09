from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

TOPE = 5000


def rotulo(texto: str, nombre: str = "Titulo") -> QLabel:
    etiqueta = QLabel(texto)
    etiqueta.setObjectName(nombre)
    return etiqueta


def boton(texto: str, accion: Callable, nombre: str = "") -> QPushButton:
    pulsador = QPushButton(texto)
    pulsador.setObjectName(nombre)
    pulsador.clicked.connect(lambda _=False: accion())
    return pulsador


def tarjeta(nombre: str = "Card") -> tuple[QFrame, QVBoxLayout]:
    marco = QFrame()
    marco.setObjectName(nombre)
    caja = QVBoxLayout(marco)
    caja.setContentsMargins(16, 14, 16, 14)
    return marco, caja


def tabla(cabeceras: list[str]) -> QTableWidget:
    rejilla = QTableWidget(0, len(cabeceras))
    rejilla.setHorizontalHeaderLabels(cabeceras)
    rejilla.setAlternatingRowColors(True)
    rejilla.setWordWrap(False)
    rejilla.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    rejilla.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    rejilla.verticalHeader().setVisible(False)
    cabecera = rejilla.horizontalHeader()
    cabecera.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    cabecera.setStretchLastSection(True)
    cabecera.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
    return rejilla


def columnas(rejilla: QTableWidget, cabeceras: list[str]) -> None:
    rejilla.setSortingEnabled(False)
    rejilla.setRowCount(0)
    rejilla.setColumnCount(len(cabeceras))
    rejilla.setHorizontalHeaderLabels(cabeceras)
    rejilla.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)


def llenar(rejilla: QTableWidget, filas: list[list]) -> None:
    visibles = filas[:TOPE]
    rejilla.setSortingEnabled(False)
    rejilla.setRowCount(0)
    rejilla.setRowCount(len(visibles))
    for y, fila in enumerate(visibles):
        for x, valor in enumerate(fila):
            celda = QTableWidgetItem()
            celda.setData(Qt.ItemDataRole.DisplayRole, valor)
            celda.setToolTip(str(valor)[:800])
            rejilla.setItem(y, x, celda)
    rejilla.resizeColumnsToContents()
    for columna in range(rejilla.columnCount()):
        rejilla.setColumnWidth(columna, min(rejilla.columnWidth(columna) + 14, 280))
    rejilla.setSortingEnabled(True)

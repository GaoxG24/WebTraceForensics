from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QMessageBox,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from webtrace_forensics.gui import piezas
from webtrace_forensics.gui.filtros import Filtros
from webtrace_forensics.informe import graficos, pdf
from webtrace_forensics.modelos import Resultado
from webtrace_forensics.nucleo import imagen
from webtrace_forensics.nucleo.caso import archivo

CELDAS = (
    (0, 0, 1, 1), (0, 1, 1, 1), (1, 0, 1, 2), (2, 0, 1, 2),
    (3, 0, 1, 1), (3, 1, 1, 1), (4, 0, 1, 1), (4, 1, 1, 1),
)


class Lienzo(FigureCanvasQTAgg):
    def wheelEvent(self, evento) -> None:
        evento.ignore()


class EtapaReporte(QWidget):
    def __init__(self, estado: Callable[[str], None], anotar: Callable[[str], None]) -> None:
        super().__init__()
        self.estado = estado
        self.anotar = anotar
        self.resultado: Resultado | None = None
        raiz = QVBoxLayout(self)

        fila = QHBoxLayout()
        fila.addWidget(piezas.rotulo("Informe"))
        self.hueco = QHBoxLayout()
        fila.addLayout(self.hueco, 1)
        fila.addWidget(piezas.boton("Exportar PDF", self.exportar, "PrimaryBtn"))
        raiz.addLayout(fila)

        self.filtros = Filtros()
        self.filtros.cambiado.connect(self.dibujar)
        raiz.addWidget(self.filtros)

        desplazable = QScrollArea()
        desplazable.setWidgetResizable(True)
        lienzo = QWidget()
        self.rejilla = QGridLayout(lienzo)
        desplazable.setWidget(lienzo)
        raiz.addWidget(desplazable, 1)

    def vaciar(self) -> None:
        while self.rejilla.count():
            pieza = self.rejilla.takeAt(0)
            if pieza.widget():
                pieza.widget().deleteLater()

    def limpiar(self) -> None:
        self.resultado = None
        self.filtros.resultado = None
        self.filtros.estado.setText("")
        self.vaciar()

    def mostrar(self, res: Resultado) -> None:
        self.resultado = res
        self.filtros.preparar(res)

    def dibujar(self) -> None:
        self.vaciar()
        vista = self.filtros.aplicar()
        if not vista:
            return
        for crear, celda in zip(graficos.FIGURAS, CELDAS):
            grafico = Lienzo(crear(vista))
            grafico.setMinimumSize(440, 330)
            self.rejilla.addWidget(grafico, *celda)

    def preparar(self) -> Resultado:
        vista = self.filtros.aplicar()
        if not vista.filtro:
            return self.resultado
        return replace(self.resultado, graficos=graficos.generar(vista), filtro=vista.filtro)

    def exportar(self) -> None:
        if not self.resultado:
            return
        caso = self.resultado.caso
        sugerido = f"{archivo(f'{caso.numero} {caso.nombre}')}.pdf"
        ruta, _ = QFileDialog.getSaveFileName(self, "Exportar informe", sugerido, "PDF (*.pdf)")
        if not ruta:
            return
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            self.anotar(f"Generación del informe PDF: {Path(ruta).name}.")
            imagen.proteger(Path(ruta), self.resultado.evidencia.ruta)
            pdf.exportar(self.preparar(), Path(ruta))
        except Exception as error:
            QApplication.restoreOverrideCursor()
            QMessageBox.warning(self, "Informe", f"No se pudo generar el informe ({type(error).__name__}).")
            return
        QApplication.restoreOverrideCursor()
        self.estado(f"Informe guardado en {ruta}")
        QDesktopServices.openUrl(QUrl.fromLocalFile(ruta))

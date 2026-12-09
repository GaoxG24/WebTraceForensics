from __future__ import annotations

from PySide6.QtWidgets import QCalendarWidget, QToolButton


class Calendario(QCalendarWidget):
    def __init__(self) -> None:
        super().__init__()
        self.meses: set[tuple[int, int]] = set()
        self.previa = (0, 0)
        self.currentPageChanged.connect(self.ajustar)

    def fijar(self, meses: set[tuple[int, int]]) -> None:
        self.meses = meses
        self.revisar()

    def revisar(self) -> None:
        self.ajustar(self.yearShown(), self.monthShown())

    def validos(self) -> list[tuple[int, int]]:
        inicio, fin = self.minimumDate(), self.maximumDate()
        return sorted(m for m in self.meses if (inicio.year(), inicio.month()) <= m <= (fin.year(), fin.month()))

    def ajustar(self, anio: int, mes: int) -> None:
        validos = self.validos()
        if not validos:
            return
        pagina = (anio, mes)
        if pagina not in validos:
            despues = [m for m in validos if m > pagina]
            antes = [m for m in validos if m < pagina]
            if despues and (pagina > self.previa or not antes):
                self.setCurrentPage(*despues[0])
            else:
                self.setCurrentPage(*antes[-1])
            return
        self.previa = pagina
        menu = self.findChild(QToolButton, "qt_calendar_monthbutton").menu()
        for numero, accion in enumerate(menu.actions(), 1):
            accion.setVisible((anio, numero) in validos)

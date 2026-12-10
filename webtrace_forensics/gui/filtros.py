from __future__ import annotations

from collections import Counter

from PySide6.QtCore import QDate, QTimer, Signal
from PySide6.QtWidgets import QComboBox, QDateEdit, QFrame, QGridLayout, QLineEdit

from webtrace_forensics.analisis import fechas, filtro
from webtrace_forensics.gui import piezas
from webtrace_forensics.gui.calendario import Calendario
from webtrace_forensics.modelos import Resultado

FORMATO = "yyyy-MM-dd"
HORARIOS = (
    ("Todo el día", None),
    ("00:00 - 05:59", (0, 5)),
    ("06:00 - 11:59", (6, 11)),
    ("12:00 - 17:59", (12, 17)),
    ("18:00 - 23:59", (18, 23)),
)


def fecha() -> QDateEdit:
    campo = QDateEdit()
    campo.setCalendarPopup(True)
    campo.setDisplayFormat(FORMATO)
    campo.setCalendarWidget(Calendario())
    return campo


def lista() -> QComboBox:
    campo = QComboBox()
    campo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
    campo.setMinimumContentsLength(14)
    return campo


class Filtros(QFrame):
    cambiado = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("Card")
        self.resultado: Resultado | None = None
        self.limites = (QDate(), QDate())
        self.pausa = QTimer(self)
        self.pausa.setSingleShot(True)
        self.pausa.setInterval(300)
        self.pausa.timeout.connect(self.cambiado)

        self.desde = fecha()
        self.hasta = fecha()
        self.horario = lista()
        for nombre, valor in HORARIOS:
            self.horario.addItem(nombre, valor)
        self.tipo = lista()
        self.navegador = lista()
        self.perfil = lista()
        self.sitio = lista()
        self.texto = QLineEdit()

        rejilla = QGridLayout(self)
        rejilla.setContentsMargins(10, 8, 10, 8)
        campos = (
            (("Desde", self.desde), ("Hasta", self.hasta), ("Horario", self.horario), ("Tipo", self.tipo)),
            (("Navegador", self.navegador), ("Perfil", self.perfil), ("Sitio", self.sitio), ("Buscar", self.texto)),
        )
        for fila, grupo in enumerate(campos):
            for columna, (nombre, campo) in enumerate(grupo):
                rejilla.addWidget(piezas.rotulo(nombre, "Tenue"), fila, columna * 2)
                rejilla.addWidget(campo, fila, columna * 2 + 1)
                rejilla.setColumnStretch(columna * 2 + 1, 1)
        rejilla.addWidget(piezas.boton("Quitar filtros", self.restablecer), 0, 8)
        self.estado = piezas.rotulo("", "Tenue")
        rejilla.addWidget(self.estado, 2, 0, 1, 9)

        self.desde.dateChanged.connect(self.hasta.setMinimumDate)
        self.desde.dateChanged.connect(lambda _: self.hasta.calendarWidget().revisar())
        for campo in (self.desde, self.hasta):
            campo.dateChanged.connect(lambda _: self.pausa.start())
        for campo in (self.horario, self.tipo, self.perfil, self.sitio):
            campo.currentIndexChanged.connect(lambda _: self.pausa.start())
        self.navegador.currentIndexChanged.connect(lambda _: self.perfilar())
        self.texto.textChanged.connect(lambda _: self.pausa.start())

    def preparar(self, res: Resultado) -> None:
        self.resultado = res
        momentos = [r.us for r in (*res.visitas, *res.busquedas, *res.descargas, *res.autocompletado)]
        momentos += [filtro.momento(c) for c in res.cookies]
        validos = [us for us in momentos if us]
        hoy = QDate.currentDate()
        self.limites = (hoy, hoy)
        locales = sorted(fechas.local(us, res.evidencia.zona) for us in validos)
        if locales:
            self.limites = tuple(QDate(m.year, m.month, m.day) for m in (locales[0], locales[-1]))
        meses = {(m.year, m.month) for m in locales}

        registros = (*res.visitas, *res.busquedas, *res.descargas, *res.cookies, *res.autocompletado, *res.extensiones)
        sitios = Counter(v.dominio for v in res.visitas if v.dominio)
        sitios.update({d.dominio: 0 for d in res.descargas if d.dominio})
        for campo, primero, opciones in (
            (self.tipo, "Todos los tipos", filtro.TIPOS),
            (self.navegador, "Todos los navegadores", sorted({r.navegador for r in registros})),
            (self.sitio, "Todos los sitios", [nombre for nombre, _ in sitios.most_common()]),
        ):
            campo.blockSignals(True)
            campo.clear()
            campo.addItem(primero, "")
            for opcion in opciones:
                campo.addItem(opcion, opcion)
            campo.blockSignals(False)
        self.restablecer()
        for campo in (self.desde, self.hasta):
            campo.calendarWidget().fijar(meses)

    def perfilar(self) -> None:
        elegido = self.navegador.currentData()
        res = self.resultado
        registros = (
            (*res.visitas, *res.busquedas, *res.descargas, *res.cookies, *res.autocompletado, *res.extensiones)
            if res
            else ()
        )
        nombres = sorted({filtro.nombrar(r) for r in registros if not elegido or r.navegador == elegido})
        self.perfil.blockSignals(True)
        self.perfil.clear()
        self.perfil.addItem("Todos los perfiles", "")
        for nombre in filter(None, nombres):
            self.perfil.addItem(nombre, nombre)
        self.perfil.blockSignals(False)
        self.pausa.start()

    def restablecer(self) -> None:
        primero, ultimo = self.limites
        for campo in (self.desde, self.hasta):
            campo.blockSignals(True)
            campo.setDateRange(primero, ultimo)
        self.desde.setDate(primero)
        self.hasta.setDate(ultimo)
        for campo in (self.desde, self.hasta):
            campo.blockSignals(False)
            campo.calendarWidget().revisar()
        for campo in (self.horario, self.tipo, self.navegador, self.sitio):
            campo.blockSignals(True)
            campo.setCurrentIndex(0)
            campo.blockSignals(False)
        self.texto.blockSignals(True)
        self.texto.clear()
        self.texto.blockSignals(False)
        self.perfilar()
        self.pausa.stop()
        self.cambiado.emit()

    def criterio(self) -> filtro.Criterio:
        primero, ultimo = self.limites
        desde, hasta = self.desde.date(), self.hasta.date()
        return filtro.Criterio(
            desde=desde.toString(FORMATO) if desde != primero else "",
            hasta=hasta.toString(FORMATO) if hasta != ultimo else "",
            horas=self.horario.currentData(),
            tipo=self.tipo.currentData() or "",
            navegador=self.navegador.currentData() or "",
            perfil=self.perfil.currentData() or "",
            sitio=self.sitio.currentData() or "",
            texto=self.texto.text().strip(),
        )

    def aplicar(self) -> Resultado | None:
        res = self.resultado
        if not res:
            self.estado.setText("")
            return None
        vista = filtro.aplicar(res, self.criterio())
        inicio = "Filtro activo" if vista.filtro else "Sin filtros"
        self.estado.setText(
            f"{inicio}: {filtro.total(vista)} de {filtro.total(res)} registros. "
            f"Zona horaria de la evidencia: {res.evidencia.zona_texto}."
        )
        return vista

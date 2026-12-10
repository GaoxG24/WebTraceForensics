from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QSplitter,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from webtrace_forensics.analisis import relacion
from webtrace_forensics.gui import piezas, redaccion
from webtrace_forensics.gui.filtros import Filtros
from webtrace_forensics.modelos import Resultado

INDICADORES = ("visitas", "dominios", "busquedas", "descargas", "cookies")
TITULOS = ("Visitas", "Sitios", "Búsquedas", "Descargas", "Cookies")
SITIOS = ["Sitio", "Visitas", "URLs", "Búsquedas", "Descargas", "Cookies", "Primera visita", "Última visita"]
RELACION = ["Tipo", "Veces", "Fecha", "Detalle"]
LISTAS = (
    ("Cronología", ["Fecha", "Tipo", "Navegador", "Sitio", "Motor", "Resumen", "Detalle"]),
    ("Historial", ["Fecha", "Navegador", "Usuario", "Sitio", "Título", "URL", "Visitas", "Transición", "Condición"]),
    ("Búsquedas", ["Fecha", "Navegador", "Perfil", "Motor", "Consulta", "URL", "Condición"]),
    (
        "Descargas",
        [
            "Fecha", "Navegador", "Archivo", "Sitio", "Bytes", "Estado", "Abierta", "Aviso del navegador", "URL",
            "Destino", "Condición",
        ],
    ),
    (
        "Cookies",
        [
            "Host", "Nombre", "Valor", "Almacenamiento", "Categoría", "Navegador", "Secure", "HttpOnly",
            "Último acceso", "Condición",
        ],
    ),
    ("Autocompletado", ["Última vez", "Navegador", "Perfil", "Campo", "Valor", "Veces", "Condición"]),
    ("Extensiones", ["Nombre", "Identificador", "Versión", "Instalada", "Estado", "Navegador", "Perfil", "Condición"]),
)
ARTEFACTOS = ["Navegador", "Usuario", "Perfil", "Artefacto", "Inodo", "Bytes", "Ruta en la imagen", "SHA-256"]


def si(valor: bool) -> str:
    return "Sí" if valor else "No"


def visor() -> QPlainTextEdit:
    texto = QPlainTextEdit()
    texto.setReadOnly(True)
    return texto


class EtapaAnalisis(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.vista: Resultado | None = None
        raiz = QVBoxLayout(self)
        fila = QHBoxLayout()
        fila.addWidget(piezas.rotulo("Análisis web"))
        self.hueco = QHBoxLayout()
        fila.addLayout(self.hueco, 1)
        raiz.addLayout(fila)

        self.filtros = Filtros()
        self.filtros.cambiado.connect(self.refrescar)
        raiz.addWidget(self.filtros)

        fila = QHBoxLayout()
        self.cifras: dict[str, QLabel] = {}
        for clave, titulo in zip(INDICADORES, TITULOS):
            marco, caja = piezas.tarjeta("KpiCard")
            caja.setContentsMargins(8, 4, 8, 4)
            caja.setSpacing(0)
            cifra = piezas.rotulo("-", "Cifra")
            cifra.setAlignment(Qt.AlignmentFlag.AlignCenter)
            nombre = piezas.rotulo(titulo, "Tenue")
            nombre.setAlignment(Qt.AlignmentFlag.AlignCenter)
            caja.addWidget(cifra)
            caja.addWidget(nombre)
            fila.addWidget(marco)
            self.cifras[clave] = cifra
        raiz.addLayout(fila)

        pestanas = QTabWidget()
        self.conclusiones = QTextEdit()
        self.conclusiones.setReadOnly(True)
        pestanas.addTab(self.conclusiones, "Conclusiones")

        division = QSplitter(Qt.Orientation.Vertical)
        self.sitios = piezas.tabla(SITIOS)
        self.relacion = piezas.tabla(RELACION)
        self.sitios.itemSelectionChanged.connect(self.detallar)
        division.addWidget(self.sitios)
        division.addWidget(self.relacion)
        pestanas.addTab(division, "Hallazgos por sitio")

        self.listas = []
        for titulo, cabeceras in LISTAS:
            rejilla = piezas.tabla(cabeceras)
            pestanas.addTab(rejilla, titulo)
            self.listas.append(rejilla)

        pagina = QWidget()
        caja = QVBoxLayout(pagina)
        self.ficha = visor()
        self.artefactos = piezas.tabla(ARTEFACTOS)
        caja.addWidget(self.ficha, 1)
        caja.addWidget(self.artefactos, 1)
        pestanas.addTab(pagina, "Evidencia y artefactos")
        raiz.addWidget(pestanas, 1)
        self.aviso = piezas.rotulo("", "Tenue")
        raiz.addWidget(self.aviso)

    def limpiar(self) -> None:
        self.vista = None
        self.filtros.resultado = None
        self.filtros.estado.setText("")
        for cifra in self.cifras.values():
            cifra.setText("-")
        self.conclusiones.clear()
        self.ficha.clear()
        for rejilla in (self.sitios, self.relacion, self.artefactos, *self.listas):
            rejilla.setRowCount(0)

    def mostrar(self, res: Resultado) -> None:
        ev = res.evidencia
        self.ficha.setPlainText("\n".join([
            f"Nombre: {ev.nombre}",
            f"Tamaño: {ev.tamano:,} bytes",
            f"Sistema de archivos: {ev.sistema}",
            f"Particiones: {ev.particiones}",
            f"Sistema operativo: {ev.so}",
            f"Zona horaria: {ev.zona_texto}",
            f"Origen de la zona horaria: {ev.zona_fuente}",
            f"Usuarios: {', '.join(ev.usuarios) or 'N/D'}",
            f"Navegadores: {', '.join(ev.navegadores) or 'N/D'}",
            f"Detalle: {ev.detalle}",
            *ev.bitacora,
        ]))
        piezas.llenar(
            self.artefactos,
            [
                [a.navegador, a.usuario, a.perfil, a.tipo, a.inodo, a.tamano, a.origen, a.sha256]
                for a in ev.artefactos
            ],
        )
        self.filtros.preparar(res)

    def detallar(self) -> None:
        elegidas = self.sitios.selectedItems()
        if not self.vista or not elegidas:
            self.relacion.setRowCount(0)
            return
        dominio = self.sitios.item(elegidas[0].row(), 0).text()
        piezas.llenar(self.relacion, relacion.detalle(self.vista, dominio))

    def refrescar(self) -> None:
        res = self.vista = self.filtros.aplicar()
        if not res:
            return
        for clave in INDICADORES:
            self.cifras[clave].setText(str(getattr(res.resumen, clave)))
        redaccion.escribir(self.conclusiones, res.conclusiones)
        piezas.llenar(
            self.sitios,
            [
                [s.dominio, s.visitas, s.urls, s.busquedas, s.descargas, s.cookies, s.primera, s.ultima]
                for s in res.resumen.sitios
            ],
        )
        self.sitios.selectRow(0)
        self.detallar()

        grupos = (
            [[e.fecha, e.tipo, e.navegador, e.dominio, e.motor, e.resumen, e.detalle] for e in res.cronologia],
            [
                [v.fecha, v.navegador, v.usuario, v.dominio, v.titulo, v.url, v.veces, v.transicion, v.condicion]
                for v in res.visitas
            ],
            [[b.fecha, b.navegador, b.perfil, b.motor, b.consulta, b.url, b.condicion] for b in res.busquedas],
            [
                [
                    d.fecha, d.navegador, d.archivo, d.dominio, d.tamano, d.estado, d.abierta, d.aviso, d.url,
                    d.destino, d.condicion,
                ]
                for d in res.descargas
            ],
            [
                [
                    c.host, c.nombre, c.valor, c.almacenamiento, c.categoria, c.navegador, si(c.segura),
                    si(c.httponly), c.acceso, c.condicion,
                ]
                for c in res.cookies
            ],
            [
                [a.ultima, a.navegador, a.perfil, a.campo, a.valor, a.veces, a.condicion]
                for a in res.autocompletado
            ],
            [
                [e.nombre, e.id, e.version, e.instalada, e.activa, e.navegador, e.perfil, e.condicion]
                for e in res.extensiones
            ],
        )
        recortado = False
        for rejilla, filas in zip(self.listas, grupos):
            recortado = recortado or len(filas) > piezas.TOPE
            piezas.llenar(rejilla, filas)
        self.aviso.setText(
            f"Cada tabla muestra como máximo {piezas.TOPE} filas; use los filtros." if recortado else ""
        )

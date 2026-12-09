from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from webtrace_forensics.gui import piezas
from webtrace_forensics.informe import hoja
from webtrace_forensics.modelos import Resultado
from webtrace_forensics.nucleo import imagen, rutas
from webtrace_forensics.nucleo.caso import archivo

ORIGEN = ["Navegador", "Usuario", "Perfil"]
ARCHIVOS = "Archivos extraídos"
CRONOLOGIA = "Cronología"
CATEGORIAS = (CRONOLOGIA, "Historial", "Búsquedas", "Descargas", "Cookies")


def si(valor: bool) -> str:
    return "Sí" if valor else "No"


def origen(registro) -> list[str]:
    return [registro.navegador, registro.usuario, registro.perfil]


TABLAS = {
    CRONOLOGIA: (
        ["Fecha", "Tipo", "Sitio", "Motor", "Resumen", "Detalle", *ORIGEN],
        lambda e: [e.fecha, e.tipo, e.dominio, e.motor, e.resumen, e.detalle, *origen(e)],
    ),
    "Historial": (
        ["Fecha", "Título", "URL", "Sitio", "Visitas", "Transición", *ORIGEN],
        lambda v: [v.fecha, v.titulo, v.url, v.dominio, v.veces, v.transicion, *origen(v)],
    ),
    "Búsquedas": (
        ["Fecha", "Motor", "Consulta", "URL", *ORIGEN],
        lambda b: [b.fecha, b.motor, b.consulta, b.url, *origen(b)],
    ),
    "Descargas": (
        ["Fecha", "Archivo", "Sitio", "Bytes", "Estado", "Abierta", "Aviso del navegador", "URL", "Destino", *ORIGEN],
        lambda d: [d.fecha, d.archivo, d.dominio, d.tamano, d.estado, d.abierta, d.aviso, d.url, d.destino, *origen(d)],
    ),
    "Cookies": (
        ["Host", "Nombre", "Ruta", "Categoría", "Secure", "HttpOnly", "Creada", "Último acceso", "Expira", *ORIGEN],
        lambda c: [c.host, c.nombre, c.ruta, c.categoria, si(c.segura), si(c.httponly), c.creada, c.acceso, c.expira, *origen(c)],
    ),
    ARCHIVOS: (
        [*ORIGEN, "Artefacto", "Partición", "Inodo", "Bytes", "Ruta en la imagen", "SHA-256"],
        lambda par: [*origen(par[0]), par[0].tipo, par[0].particion, par[0].inodo, par[0].tamano, par[0].origen, par[1].sha256],
    ),
}


class EtapaArbol(QWidget):
    def __init__(self, estado: Callable[[str], None]) -> None:
        super().__init__()
        self.estado = estado
        self.resultado: Resultado | None = None
        self.nodos: list[tuple[str, list]] = []
        self.categoria = ""
        self.filas: list[list] = []
        raiz = QVBoxLayout(self)

        fila = QHBoxLayout()
        fila.addWidget(piezas.rotulo("Árbol de navegación"))
        self.hueco = QHBoxLayout()
        fila.addLayout(self.hueco, 1)
        raiz.addLayout(fila)

        self.arbol = QTreeWidget()
        self.arbol.setHeaderHidden(True)
        self.arbol.currentItemChanged.connect(lambda *_: self.elegir())

        panel = QWidget()
        caja = QVBoxLayout(panel)
        caja.setContentsMargins(0, 0, 0, 0)
        fila = QHBoxLayout()
        self.pausa = QTimer(self)
        self.pausa.setSingleShot(True)
        self.pausa.setInterval(300)
        self.pausa.timeout.connect(self.refrescar)
        self.filtro = QLineEdit()
        self.filtro.textChanged.connect(lambda _: self.pausa.start())
        fila.addWidget(piezas.rotulo("Buscar", "Tenue"))
        fila.addWidget(self.filtro, 1)
        fila.addWidget(piezas.boton("Exportar CSV", self.exportar, "PrimaryBtn"))
        self.original = piezas.boton("Exportar archivo original", self.recuperar)
        fila.addWidget(self.original)
        caja.addLayout(fila)

        division = QSplitter(Qt.Orientation.Vertical)
        self.tabla = piezas.tabla([""])
        self.tabla.itemSelectionChanged.connect(self.detallar)
        self.detalle = QPlainTextEdit()
        self.detalle.setReadOnly(True)
        division.addWidget(self.tabla)
        division.addWidget(self.detalle)
        division.setSizes([420, 180])
        caja.addWidget(division, 1)
        self.cuenta = piezas.rotulo("", "Tenue")
        caja.addWidget(self.cuenta)

        principal = QSplitter(Qt.Orientation.Horizontal)
        principal.addWidget(self.arbol)
        principal.addWidget(panel)
        principal.setSizes([300, 900])
        principal.setStretchFactor(1, 1)
        raiz.addWidget(principal, 1)
        self.original.setEnabled(False)

    def limpiar(self) -> None:
        self.resultado = None
        self.arbol.clear()
        self.nodos = []
        self.filtro.clear()
        self.elegir()

    def nodo(
        self, padre, texto: str, categoria: str, registros: list, contar: bool = True
    ) -> QTreeWidgetItem:
        elemento = QTreeWidgetItem([f"{texto} ({len(registros)})" if contar else texto])
        elemento.setData(0, Qt.ItemDataRole.UserRole, len(self.nodos))
        self.nodos.append((categoria, registros))
        padre.addChild(elemento)
        return elemento

    def ramas(self, padre, grupos: dict[str, list]) -> None:
        for categoria in CATEGORIAS:
            registros = grupos.get(categoria, [])
            rama = self.nodo(padre, categoria, categoria, registros)
            campo = {"Historial": "dominio", "Cookies": "host"}.get(categoria)
            if not campo:
                continue
            sitios = defaultdict(list)
            for registro in registros:
                sitios[getattr(registro, campo) or "(sin sitio)"].append(registro)
            for sitio, propios in sorted(sitios.items(), key=lambda par: (-len(par[1]), par[0])):
                self.nodo(rama, sitio, categoria, propios)

    def mostrar(self, res: Resultado) -> None:
        self.limpiar()
        self.resultado = res
        listas = dict(zip(CATEGORIAS, (res.cronologia, res.visitas, res.busquedas, res.descargas, res.cookies)))
        pares = list(zip(res.evidencia.artefactos, res.hashes[1:]))
        perfiles: dict[tuple, dict[str, list]] = defaultdict(lambda: defaultdict(list))
        for categoria, registros in listas.items():
            for registro in registros:
                perfiles[tuple(origen(registro))][categoria].append(registro)
        for par in pares:
            perfiles[tuple(origen(par[0]))][ARCHIVOS].append(par)

        invisible = self.arbol.invisibleRootItem()
        imagen_raiz = self.nodo(invisible, res.evidencia.nombre, ARCHIVOS, pares, False)
        imagen_raiz.setExpanded(True)
        for navegador in sorted({clave[0] for clave in perfiles}):
            eventos = [e for e in res.cronologia if e.navegador == navegador]
            rama = self.nodo(imagen_raiz, navegador, CRONOLOGIA, eventos, False)
            rama.setExpanded(True)
            for clave in sorted(c for c in perfiles if c[0] == navegador):
                grupos = perfiles[clave]
                nombre = " / ".join(parte for parte in clave[1:] if parte)
                perfil = rama
                if nombre:
                    perfil = self.nodo(rama, nombre, CRONOLOGIA, grupos.get(CRONOLOGIA, []), False)
                    perfil.setExpanded(True)
                self.ramas(perfil, grupos)
                self.nodo(perfil, ARCHIVOS, ARCHIVOS, grupos.get(ARCHIVOS, []))
        self.arbol.setCurrentItem(imagen_raiz.child(0) or imagen_raiz)

    def elegir(self) -> None:
        elemento = self.arbol.currentItem()
        indice = elemento.data(0, Qt.ItemDataRole.UserRole) if elemento else None
        self.categoria = self.nodos[indice][0] if indice is not None and self.nodos else ""
        self.refrescar()

    def refrescar(self) -> None:
        self.detalle.clear()
        self.original.setEnabled(False)
        elemento = self.arbol.currentItem()
        if not self.categoria or not elemento:
            self.filas = []
            self.tabla.setRowCount(0)
            self.cuenta.setText("")
            return
        cabeceras, convertir = TABLAS[self.categoria]
        registros = self.nodos[elemento.data(0, Qt.ItemDataRole.UserRole)][1]
        texto = self.filtro.text().strip().lower()
        filas = [convertir(r) for r in registros]
        if texto:
            filas = [f for f in filas if any(texto in str(valor).lower() for valor in f)]
        self.filas = filas
        piezas.columnas(self.tabla, cabeceras)
        piezas.llenar(self.tabla, filas)
        extra = f" (en pantalla {piezas.TOPE}; el CSV las incluye todas)" if len(filas) > piezas.TOPE else ""
        self.cuenta.setText(f"{len(filas)} registros{extra}")

    def seleccion(self) -> dict[str, str]:
        elegidas = self.tabla.selectedItems()
        if not elegidas:
            return {}
        fila = elegidas[0].row()
        return {
            self.tabla.horizontalHeaderItem(x).text(): self.tabla.item(fila, x).text()
            for x in range(self.tabla.columnCount())
        }

    def detallar(self) -> None:
        campos = self.seleccion()
        self.detalle.setPlainText("\n".join(f"{nombre}: {valor}" for nombre, valor in campos.items()))
        self.original.setEnabled(self.categoria == ARCHIVOS and bool(campos))

    def destino(self, titulo: str, sugerido: str, filtro: str) -> Path | None:
        ruta, _ = QFileDialog.getSaveFileName(self, titulo, sugerido, filtro)
        return Path(ruta) if ruta else None

    def exportar(self) -> None:
        if not self.resultado or not self.categoria:
            return
        caso = self.resultado.caso
        sugerido = f"{archivo(f'{caso.nombre} {caso.numero} {self.categoria}')}.csv"
        ruta = self.destino("Exportar registros", sugerido, "CSV (*.csv)")
        if not ruta:
            return
        try:
            imagen.proteger(ruta, self.resultado.evidencia.ruta)
            hoja.guardar(ruta, TABLAS[self.categoria][0], self.filas)
        except (OSError, RuntimeError) as error:
            QMessageBox.warning(self, "Exportar", f"No se pudo exportar: {error}")
            return
        self.estado(f"Exportado: {ruta.name}")

    def recuperar(self) -> None:
        campos = self.seleccion()
        if not self.resultado or not campos:
            return
        buscado = (campos.get("Partición"), campos.get("Inodo"), campos.get("Ruta en la imagen"))
        pares = zip(self.resultado.evidencia.artefactos, self.resultado.hashes[1:])
        par = next((p for p in pares if (str(p[0].particion), p[0].inodo, p[0].origen) == buscado), None)
        if not par:
            return
        art, huella = par
        sugerido = str(rutas.segura(rutas.partes(art.origen)[-1]))
        ruta = self.destino("Exportar archivo original", sugerido, "Todos los archivos (*)")
        if not ruta:
            return
        try:
            nueva = imagen.recuperar(Path(self.resultado.evidencia.ruta), art, ruta)
        except (OSError, RuntimeError, ValueError) as error:
            QMessageBox.warning(self, "Exportar", f"No se pudo extraer el archivo: {error}")
            return
        if nueva.sha256 != huella.sha256:
            QMessageBox.warning(self, "Integridad", "El SHA-256 del archivo exportado no coincide con el del análisis.")
            return
        self.estado(f"Exportado {ruta.name}: SHA-256 verificado.")

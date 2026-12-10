from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QDir
from PySide6.QtGui import QCloseEvent, QIcon
from PySide6.QtWidgets import (
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from webtrace_forensics import __version__
from webtrace_forensics.gui.etapas.analisis import EtapaAnalisis
from webtrace_forensics.gui.etapas.arbol import EtapaArbol
from webtrace_forensics.gui.etapas.caso import EtapaCaso
from webtrace_forensics.gui.etapas.evidencia import EtapaEvidencia
from webtrace_forensics.gui.etapas.huellas import EtapaHuellas
from webtrace_forensics.gui.etapas.reporte import EtapaReporte
from webtrace_forensics.gui.hilo import Hilo
from webtrace_forensics.gui.linea import Linea
from webtrace_forensics.gui.nav import Nav
from webtrace_forensics.informe.plantilla import LOGO
from webtrace_forensics.modelos import Caso, Hash, Resultado, ahora
from webtrace_forensics.nucleo import flujo
from webtrace_forensics.nucleo import huellas as sumas

ESTILO = Path(__file__).parent / "qss" / "claro.qss"
PASOS = ("Datos del caso", "Imagen forense", "Integridad", "Análisis web", "Árbol de navegación", "Informe")
CASO, IMAGEN, HUELLAS, ANALISIS, ARBOL, INFORME = range(len(PASOS))


class Ventana(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"WebTraceForensics v{__version__}")
        self.setWindowIcon(QIcon(str(LOGO)))
        self.resize(1280, 840)
        QDir.addSearchPath("img", str(Path(__file__).parent / "img"))
        self.setStyleSheet(ESTILO.read_text(encoding="utf-8"))
        self.actual = CASO
        self.tope = CASO
        self.ocupada = False
        self.caso: Caso | None = None
        self.huella: Hash | None = None
        self.resultado: Resultado | None = None
        self.ruta: Path | None = None
        self.hilo: Hilo | None = None
        self.destino: Callable | None = None
        self.regreso = CASO
        self.auditoria: list[tuple[str, str]] = []

        self.datos = EtapaCaso()
        self.evidencia = EtapaEvidencia(self.cambiar)
        self.huellas = EtapaHuellas()
        self.analisis = EtapaAnalisis()
        self.arbol = EtapaArbol(self.informar, self.anotar)
        self.reporte = EtapaReporte(self.informar, self.anotar)
        self.armar()
        self.paso(CASO)

    def armar(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        raiz = QVBoxLayout(central)

        self.linea = Linea(PASOS, self.saltar)
        raiz.addWidget(self.linea)

        self.paginas = QStackedWidget()
        self.navs = []
        for pagina in (self.datos, self.evidencia, self.huellas, self.analisis, self.arbol, self.reporte):
            nav = Nav(lambda: self.saltar(self.actual - 1), self.continuar)
            pagina.hueco.addWidget(nav)
            self.navs.append(nav)
            self.paginas.addWidget(pagina)
        raiz.addWidget(self.paginas, 1)

    def informar(self, texto: str) -> None:
        self.navs[self.actual].mensaje.setText(texto)

    def anotar(self, texto: str) -> None:
        self.auditoria.append((ahora(), texto))

    def paso(self, indice: int) -> None:
        self.actual = indice
        self.paginas.setCurrentIndex(indice)
        self.linea.marcar(indice, self.tope, self.ocupada)
        self.navs[indice].ajustar(indice > CASO, indice < INFORME, self.ocupada)

    def registrar(self) -> bool:
        datos = self.datos.validado()
        if not datos:
            return False
        if self.resultado:
            self.resultado.caso = datos
        if datos != self.caso:
            accion = "Datos del caso actualizados" if self.caso else "Caso registrado"
            self.anotar(f"{accion}: {datos.numero} - {datos.nombre}; investigador: {datos.investigador}.")
        self.caso = datos
        self.evidencia.fijar(datos.tipo)
        if self.ruta and self.ruta.suffix.lower() != datos.tipo:
            self.ruta = None
            self.huella = None
            self.huellas.limpiar()
            self.descartar(IMAGEN)
        self.tope = max(self.tope, IMAGEN)
        return True

    def descartar(self, tope: int) -> None:
        self.resultado = None
        self.analisis.limpiar()
        self.arbol.limpiar()
        self.reporte.limpiar()
        self.tope = min(self.tope, tope)

    def cambiar(self) -> None:
        if self.huella or self.resultado:
            self.anotar("Se eligió otra imagen: se descartaron las huellas y el análisis anteriores.")
        self.huella = None
        self.huellas.limpiar()
        self.descartar(IMAGEN)
        self.informar("")
        self.paso(IMAGEN)

    def saltar(self, indice: int) -> None:
        if self.ocupada or indice == self.actual:
            return
        if self.actual == CASO and not self.registrar():
            return
        self.informar("")
        self.paso(min(indice, self.tope))

    def continuar(self) -> None:
        self.informar("")
        if self.actual == CASO:
            if self.registrar():
                self.paso(IMAGEN)
        elif self.actual == IMAGEN:
            self.resguardar()
        elif self.actual == HUELLAS:
            self.analizar()
        elif self.actual in (ANALISIS, ARBOL):
            self.paso(self.actual + 1)

    def resguardar(self) -> None:
        ruta = self.evidencia.validado()
        if not ruta:
            return
        self.ruta = ruta
        self.tope = max(self.tope, HUELLAS)
        if self.huella:
            self.paso(HUELLAS)
        else:
            self.anotar(f"Imagen seleccionada: {ruta.name} ({ruta.stat().st_size:,} bytes).")
            self.lanzar(HUELLAS, IMAGEN, flujo.resguardar, (ruta,), self.resguardado)

    def analizar(self) -> None:
        if self.resultado:
            self.paso(ANALISIS)
            return
        declarado = self.huellas.texto()
        if declarado and not sumas.valido(declarado):
            self.informar("El hash de adquisición debe tener 32, 40 o 64 caracteres hexadecimales.")
            return
        sumas.comparar(self.huella, declarado)
        self.huellas.resultado.setText(self.huella.coincidencia)
        if declarado:
            self.anotar(f"Hash de adquisición indicado: {declarado}. {self.huella.coincidencia}.")
            if self.huella.coincidencia.startswith("No coincide") and QMessageBox.question(
                self, "Hash de adquisición",
                "El hash indicado no coincide con el calculado para la imagen. ¿Desea continuar con el análisis?",
            ) != QMessageBox.StandardButton.Yes:
                return
        self.huellas.bloquear(True)
        self.anotar("Análisis iniciado.")
        argumentos = (self.caso, self.ruta, self.huella)
        self.lanzar(ANALISIS, HUELLAS, flujo.analizar, argumentos, self.analizado)

    def lanzar(
        self, indice: int, regreso: int, tarea: Callable, argumentos: tuple, destino: Callable
    ) -> None:
        self.ocupada = True
        self.destino = destino
        self.regreso = regreso
        self.tope = indice
        self.navs[indice].barra.setValue(0)
        self.paso(indice)
        self.hilo = Hilo(tarea, argumentos)
        self.hilo.avance.connect(self.progresar)
        self.hilo.listo.connect(self.recibir)
        self.hilo.fallo.connect(self.fallar)
        self.hilo.start()

    def progresar(self, porcentaje: int, texto: str) -> None:
        self.navs[self.actual].barra.setValue(porcentaje)
        self.informar(texto)

    def liberar(self) -> None:
        self.hilo.wait()
        self.ocupada = False

    def recibir(self, valor: object) -> None:
        self.liberar()
        self.destino(valor)

    def fallar(self, texto: str) -> None:
        self.liberar()
        self.huellas.bloquear(False)
        self.anotar(f"Error: {texto}")
        self.tope = self.regreso
        self.paso(self.regreso)
        self.informar(f"Error: {texto}")
        QMessageBox.critical(self, "Error", texto)

    def resguardado(self, huella: Hash) -> None:
        self.huella = huella
        self.anotar(f"Huellas de la imagen calculadas. SHA-256: {huella.sha256}.")
        if huella.declarado:
            self.anotar(f"El E01 contiene su hash de adquisición: {huella.declarado}. {huella.coincidencia}.")
        self.huellas.mostrar(huella)
        self.paso(HUELLAS)
        self.informar("Huellas calculadas. Continúe para analizar la imagen.")

    def analizado(self, res: Resultado) -> None:
        self.resultado = res
        res.auditoria = self.auditoria
        self.anotar(
            f"Análisis completado: {len(res.evidencia.artefactos)} artefacto(s), {len(res.visitas)} visitas, "
            f"{len(res.busquedas)} búsquedas, {len(res.descargas)} descargas, {len(res.cookies)} cookies. "
            f"Integridad de la imagen: {res.hashes[0].estado}."
        )
        self.huellas.mostrar(res.hashes[0])
        self.analisis.mostrar(res)
        self.arbol.mostrar(res)
        self.reporte.mostrar(res)
        self.tope = INFORME
        self.paso(ANALISIS)
        self.informar(
            "Análisis completado."
            if res.evidencia.artefactos
            else "No se encontraron bases de datos de navegador en la imagen."
        )
        if res.hashes[0].estado != "Verificado":
            QMessageBox.warning(self, "Integridad", f"{res.hashes[0].estado}: {res.hashes[0].nota}.")

    def closeEvent(self, evento: QCloseEvent) -> None:
        if self.ocupada:
            QMessageBox.information(self, "Proceso en curso", "Espere a que termine antes de cerrar.")
            evento.ignore()
            return
        evento.accept()

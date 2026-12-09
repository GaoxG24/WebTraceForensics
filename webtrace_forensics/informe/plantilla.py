from __future__ import annotations

from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate, Paragraph

from webtrace_forensics import __version__
from webtrace_forensics.informe.estilo import APARTADO, BORDE, MARINO, SECCION, plano

LOGO = Path(__file__).resolve().parents[1] / "img" / "logo.png"
PROGRAMA = f"WebTraceForensics v{__version__}"
MARGEN = 16 * mm


class Documento(BaseDocTemplate):
    def __init__(self, destino, rotulo: str, autor: str) -> None:
        super().__init__(
            destino, pagesize=A4, leftMargin=MARGEN, rightMargin=MARGEN, topMargin=22 * mm,
            bottomMargin=18 * mm, title=rotulo, author=autor, creator=PROGRAMA,
        )
        self.rotulo = plano(rotulo, 75)
        self.total = 0
        self.cuenta = 0
        marco = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, 0, 0, 0, 0)
        self.addPageTemplates([
            PageTemplate("portada", [marco], onPage=self.portada),
            PageTemplate("cuerpo", [marco], onPage=self.cabecera),
        ])

    def beforeDocument(self) -> None:
        self.total = self.cuenta

    def afterPage(self) -> None:
        self.cuenta = self.page

    def afterFlowable(self, pieza) -> None:
        if isinstance(pieza, Paragraph) and pieza.style.name in (SECCION.name, APARTADO.name):
            nivel = 0 if pieza.style.name == SECCION.name else 1
            self.notify("TOCEntry", (nivel, pieza.getPlainText(), self.page))

    def portada(self, lienzo, _) -> None:
        ancho, alto = A4
        lienzo.saveState()
        lienzo.setFillColor(MARINO)
        lienzo.rect(0, alto - 12 * mm, ancho, 12 * mm, stroke=0, fill=1)
        lienzo.rect(0, 0, ancho, 12 * mm, stroke=0, fill=1)
        lienzo.restoreState()

    def cabecera(self, lienzo, _) -> None:
        ancho, alto = A4
        derecha = ancho - MARGEN
        lienzo.saveState()
        lienzo.drawImage(str(LOGO), MARGEN, alto - 15 * mm, 7 * mm, 7 * mm, mask="auto")
        lienzo.setFillColor(MARINO)
        lienzo.setFont("Times-Bold", 9)
        lienzo.drawString(MARGEN + 9 * mm, alto - 12.5 * mm, PROGRAMA)
        lienzo.setFont("Times-Roman", 9)
        lienzo.drawRightString(derecha, alto - 12.5 * mm, self.rotulo)
        lienzo.setStrokeColor(BORDE)
        lienzo.line(MARGEN, alto - 17 * mm, derecha, alto - 17 * mm)
        lienzo.line(MARGEN, 13 * mm, derecha, 13 * mm)
        lienzo.drawString(MARGEN, 8.5 * mm, "Documento confidencial")
        lienzo.drawRightString(derecha, 8.5 * mm, f"Página {self.page} de {self.total or self.page}")
        lienzo.restoreState()

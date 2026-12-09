from __future__ import annotations

import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, LongTable, Paragraph, TableStyle

MARINO = colors.HexColor("#0B2545")
AZUL = colors.HexColor("#1D4ED8")
SUAVE = colors.HexColor("#E8EEF7")
CEBRA = colors.HexColor("#F6F8FB")
BORDE = colors.HexColor("#9AA9C0")
ANCHO = 178 * mm

TEXTO = ParagraphStyle("texto", fontName="Times-Roman", fontSize=10, leading=13, alignment=TA_JUSTIFY, spaceAfter=3)
CENTRO = ParagraphStyle("centro", parent=TEXTO, alignment=TA_CENTER)
TITULO = ParagraphStyle(
    "titulo", parent=CENTRO, fontName="Times-Bold", fontSize=23, leading=28, textColor=MARINO, spaceAfter=10
)
SECCION = ParagraphStyle(
    "seccion", parent=TEXTO, fontName="Times-Bold", fontSize=12.5, leading=16, textColor=colors.white,
    backColor=MARINO, borderPadding=(3, 6, 4), leftIndent=6, rightIndent=6, spaceBefore=14, spaceAfter=11,
)
APARTADO = ParagraphStyle(
    "apartado", parent=TEXTO, fontName="Times-Bold", fontSize=11, leading=14, textColor=AZUL,
    spaceBefore=9, spaceAfter=5,
)
GRUPO = ParagraphStyle("grupo", parent=APARTADO, textColor=MARINO, fontSize=10)
CELDA = ParagraphStyle("celda", fontName="Times-Roman", fontSize=8, leading=9.5)
FUERTE = ParagraphStyle("fuerte", parent=CELDA, fontName="Times-Bold")
CABEZA = ParagraphStyle("cabeza", parent=FUERTE, textColor=colors.white)
CODIGO = ParagraphStyle("codigo", parent=CELDA, fontName="Courier", fontSize=7.5, wordWrap="CJK")
LISTA = ParagraphStyle("lista", parent=TEXTO, leftIndent=16, bulletIndent=4, spaceAfter=1)
LEYENDA = ParagraphStyle("leyenda", parent=CENTRO, fontName="Times-Italic", fontSize=9, spaceAfter=10)


def plano(valor: object, largo: int = 500) -> str:
    texto = re.sub(r"[\x00-\x08\x0b-\x1f]", "", str(valor))
    return texto if len(texto) <= largo else f"{texto[:largo]}..."


def limpio(valor: object, largo: int = 500) -> str:
    return escape(plano(valor, largo))


def parrafo(valor: object, estilo: ParagraphStyle = TEXTO) -> Paragraph:
    return Paragraph(limpio(valor, 1500), estilo)


def vinetas(lineas, numerada: bool = False) -> list:
    cuerpo = []
    for numero, linea in enumerate(lineas, 1):
        texto = "".join(
            f"<b>{limpio(trozo)}</b>" if indice % 2 else limpio(trozo) for indice, trozo in enumerate(linea)
        )
        cuerpo.append(Paragraph(texto, LISTA, bulletText=f"{numero}." if numerada else "•"))
    return cuerpo


def titular(texto: str, estilo: ParagraphStyle = SECCION, espacio: int = 45) -> list:
    return [CondPageBreak(espacio * mm), parrafo(texto, estilo)]


def armar(contenido: list, pesos: list[int], estilo: list, repetir: int = 0) -> LongTable:
    base = [
        ("GRID", (0, 0), (-1, -1), 0.5, BORDE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    anchos = [ANCHO * p / sum(pesos) for p in pesos]
    return LongTable(contenido, colWidths=anchos, repeatRows=repetir, style=TableStyle(base + estilo))


def tabla(cabeceras: list[str], filas: list[list], pesos: list[int], mono: tuple[int, ...] = ()):
    if not filas:
        return parrafo("Sin registros.")
    contenido = [[Paragraph(limpio(c), CABEZA) for c in cabeceras]]
    for fila in filas:
        contenido.append([Paragraph(limpio(v), CODIGO if i in mono else CELDA) for i, v in enumerate(fila)])
    estilo = [("BACKGROUND", (0, 0), (-1, 0), MARINO), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, CEBRA])]
    return armar(contenido, pesos, estilo, 1)


def ficha(filas: list[tuple[str, object]], mono: bool = False, titulo: str = "") -> LongTable:
    contenido = [[Paragraph(limpio(titulo), CABEZA), ""]] if titulo else []
    contenido += [
        [Paragraph(limpio(k), FUERTE), Paragraph(limpio(v, 2000).replace("\n", "<br/>"), CODIGO if mono else CELDA)]
        for k, v in filas
    ]
    inicio = 1 if titulo else 0
    estilo = [("BACKGROUND", (0, inicio), (0, -1), SUAVE)]
    if titulo:
        estilo += [("SPAN", (0, 0), (-1, 0)), ("BACKGROUND", (0, 0), (-1, 0), MARINO)]
    return armar(contenido, [1, 3], estilo)

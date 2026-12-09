from __future__ import annotations

from PySide6.QtGui import QFont, QTextBlockFormat, QTextCharFormat, QTextListFormat
from PySide6.QtWidgets import QTextEdit

from webtrace_forensics.modelos import Seccion


def escribir(editor: QTextEdit, secciones: list[Seccion]) -> None:
    editor.clear()
    cursor = editor.textCursor()
    normal = QTextCharFormat()
    fuerte = QTextCharFormat()
    fuerte.setFontWeight(QFont.Weight.Bold)
    for numero, seccion in enumerate(secciones):
        bloque = QTextBlockFormat()
        bloque.setTopMargin(16 if numero else 4)
        bloque.setBottomMargin(4)
        if numero:
            cursor.insertBlock(bloque, fuerte)
        else:
            cursor.setBlockFormat(bloque)
        cursor.insertText(seccion.titulo.upper(), fuerte)
        lista = QTextListFormat()
        lista.setStyle(
            QTextListFormat.Style.ListDecimal if seccion.numerada else QTextListFormat.Style.ListDisc
        )
        for posicion, linea in enumerate(seccion.lineas):
            if posicion:
                cursor.insertBlock()
            else:
                cursor.insertBlock(QTextBlockFormat(), normal)
                cursor.createList(lista)
            for indice, trozo in enumerate(linea):
                cursor.insertText(trozo, fuerte if indice % 2 else normal)
    editor.moveCursor(editor.textCursor().MoveOperation.Start)

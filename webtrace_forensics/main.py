from __future__ import annotations

import ctypes
import os
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from webtrace_forensics.gui.ventana import Ventana


def identificar() -> None:
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("WebTraceForensics")


def silenciar() -> None:
    for canal in ("stdout", "stderr"):
        if getattr(sys, canal) is None:
            setattr(sys, canal, open(os.devnull, "w", encoding="utf-8"))


def main() -> int:
    silenciar()
    identificar()
    app = QApplication(sys.argv)
    app.setApplicationName("WebTraceForensics")
    app.setStyle("Fusion")
    app.styleHints().setColorScheme(Qt.ColorScheme.Light)
    ventana = Ventana()
    ventana.showMaximized()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

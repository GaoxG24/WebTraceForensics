"""Punto de entrada principal de WebTraceForensics (GUI PySide6 o CLI opcional)."""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path


def _run_cli(args: argparse.Namespace) -> int:
    from webtrace_forensics.core.pipeline import run_forensic_pipeline
    from webtrace_forensics.models import CaseInfo
    from webtrace_forensics.reporting.html_report import export_html_report
    from webtrace_forensics.reporting.pdf_report import export_pdf_report

    case = CaseInfo(
        case_number=args.case_number,
        case_name=args.case_name,
        investigator=args.investigator,
    )
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    res = run_forensic_pipeline(
        case=case,
        source_mode=args.mode,
        source_path=Path(args.source) if args.source else None,
        work_dir=Path(tempfile.mkdtemp(prefix="wtf_cli_")),
        adb_serial=args.adb_serial,
        progress_cb=lambda pct, msg: print(f"[{pct:3d}%] {msg}"),
    )
    html_path = export_html_report(res, out_dir / f"Informe_{case.case_number}.html")
    pdf_path = export_pdf_report(res, out_dir / f"Informe_{case.case_number}.pdf")
    print(f"HTML generado: {html_path}")
    print(f"PDF generado:  {pdf_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="WebTraceForensics — Análisis Forense de Historial Web")
    parser.add_argument("--cli", action="store_true", help="Ejecutar análisis por línea de comandos sin GUI")
    parser.add_argument("--mode", choices=["disk_image", "profiles", "android_adb"], default="profiles")
    parser.add_argument("--source", help="Ruta a imagen forense (.img/.dd/.E01) o carpeta de perfiles")
    parser.add_argument("--adb-serial", default=None, help="Número de serie del dispositivo Android ADB")
    parser.add_argument("--out-dir", default="reports_out", help="Carpeta de salida para HTML/PDF")
    parser.add_argument("--case-number", default="CASO-2026-004")
    parser.add_argument("--case-name", default="Análisis Forense de Navegación Web")
    parser.add_argument("--investigator", default="GaoxG24")

    args = parser.parse_args()
    if args.cli:
        return _run_cli(args)

    from PySide6.QtWidgets import QApplication
    from webtrace_forensics.gui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("WebTraceForensics")
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

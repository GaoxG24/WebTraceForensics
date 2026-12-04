"""Prueba smoke en modo offscreen para verificar la interfaz gráfica PySide6."""

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from webtrace_forensics.core.pipeline import run_forensic_pipeline
from webtrace_forensics.gui.main_window import MainWindow
from webtrace_forensics.models import CaseInfo

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_IMG = ROOT / "sample_evidence" / "disk_images" / "caso_corporativo_004.img"


def test_gui_loads_and_populates_all_stages(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    win._load_demo_evidence()
    assert win.ev_path_in.text().endswith("caso_corporativo_004.img")

    res = run_forensic_pipeline(
        case=CaseInfo(case_number="GUI-001", case_name="Smoke GUI", investigator="GaoxG24"),
        source_mode="disk_image",
        source_path=SAMPLE_IMG,
        work_dir=tmp_path / "gui_run",
    )
    win._on_worker_done(res)
    assert win.hashes_tbl.rowCount() >= 7
    assert win.timeline_tbl.rowCount() >= 15
    assert win.findings_tbl.rowCount() >= 4
    assert win.charts_grid.count() == 4
    win.close()
    app.processEvents()

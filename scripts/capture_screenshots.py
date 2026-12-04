#!/usr/bin/env python3
"""Captura capturas reales de todas las etapas de la GUI PySide6 para la documentación."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from webtrace_forensics.core.pipeline import run_forensic_pipeline
from webtrace_forensics.gui.main_window import MainWindow
from webtrace_forensics.models import CaseInfo

OUT_DIR = ROOT / "docs" / "screenshots"
SAMPLE_IMG = ROOT / "sample_evidence" / "disk_images" / "caso_corporativo_004.img"


def capture_all() -> list[Path]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    win.resize(1340, 840)
    win._load_demo_evidence()

    with tempfile.TemporaryDirectory(prefix="wtf_shot_") as td:
        res = run_forensic_pipeline(
            case=win._current_case_info(),
            source_mode="disk_image",
            source_path=SAMPLE_IMG,
            work_dir=Path(td),
        )
        win._on_worker_done(res)
        win.show()
        app.processEvents()

        captures = [
            (0, None, "01_gestion_caso.png"),
            (1, None, "02_identificacion_evidencia.png"),
            (2, None, "03_integridad_hashes.png"),
            (3, 0, "04_cronologia_navegacion.png"),
            (3, 3, "04b_descargas_busquedas.png"),
            (4, None, "05_hallazgos_forenses.png"),
            (5, 0, "06_graficos_estadisticas.png"),
            (5, 1, "06b_vista_informe.png"),
        ]
        saved: list[Path] = []
        for stage_idx, sub_idx, fname in captures:
            win._switch_stage(stage_idx)
            if stage_idx == 3 and sub_idx is not None:
                win.analysis_tabs.setCurrentIndex(sub_idx)
            elif stage_idx == 5 and sub_idx is not None:
                win.report_tabs.setCurrentIndex(sub_idx)
            app.processEvents()
            out_path = OUT_DIR / fname
            win.grab().save(str(out_path))
            saved.append(out_path)

        win.close()
        app.processEvents()
        return saved


if __name__ == "__main__":
    paths = capture_all()
    for p in paths:
        print(f"Captura guardada: {p}")

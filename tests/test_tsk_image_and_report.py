"""Prueba integral end-to-end contra imagen forense .img (The Sleuth Kit + HTML + PDF)."""

from pathlib import Path

from webtrace_forensics.core.pipeline import run_forensic_pipeline
from webtrace_forensics.models import CaseInfo
from webtrace_forensics.reporting.html_report import export_html_report
from webtrace_forensics.reporting.pdf_report import export_pdf_report

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_IMG = ROOT / "sample_evidence" / "disk_images" / "caso_corporativo_004.img"


def test_full_pipeline_on_tsk_disk_image_and_reports(tmp_path: Path) -> None:
    assert SAMPLE_IMG.exists(), "Falta la imagen de prueba caso_corporativo_004.img"

    case = CaseInfo(
        case_number="CASO-2026-E2E",
        case_name="Auditoría Imagen Forense Ext4",
        investigator="GaoxG24",
    )
    res = run_forensic_pipeline(
        case=case,
        source_mode="disk_image",
        source_path=SAMPLE_IMG,
        work_dir=tmp_path / "run_e2e",
    )

    assert "Ext4" in res.evidence.filesystem_type
    assert "2048" in res.evidence.partition_layout
    assert res.evidence.detected_os == "Linux"
    assert "carlos.mendoza" in res.evidence.users_found
    assert len(res.hashes) >= 7  # imagen original + artefactos extraídos vía icat
    assert res.analytics.total_visits >= 12
    assert len(res.findings) >= 4
    assert len(res.chart_paths) == 4
    for p in res.chart_paths.values():
        assert Path(p).exists() and Path(p).stat().st_size > 1000

    html_out = export_html_report(res, tmp_path / "Informe_E2E.html")
    html_txt = html_out.read_text(encoding="utf-8")
    for sec in (
        "1. Información General del Caso",
        "2. Información de la Evidencia",
        "3. Validación de Integridad",
        "4. Metodología Utilizada",
        "5. Herramientas Empleadas",
        "6. Resultados del Análisis",
        "7. Hallazgos Relevantes",
        "8. Evidencia Gráfica",
        "9. Conclusiones Técnicas",
        "10. Anexos",
    ):
        assert sec in html_txt

    pdf_out = export_pdf_report(res, tmp_path / "Informe_E2E.pdf")
    assert pdf_out.exists() and pdf_out.stat().st_size > 5000
    assert pdf_out.read_bytes()[:4] == b"%PDF"

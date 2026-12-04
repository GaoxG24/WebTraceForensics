"""Etapa 6: Generación de informe técnico PDF (WeasyPrint primario + fallback ReportLab)."""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from webtrace_forensics.models import AnalysisResult
from webtrace_forensics.reporting.html_report import render_html_string


def _export_pdf_reportlab(result: AnalysisResult, output_path: Path) -> Path:
    """Generador PDF puro en Python (ReportLab) independiente de librerías nativas GTK/Pango."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#0F172A"))
    h2 = ParagraphStyle(
        "H2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9, leading=12)

    story = [
        Paragraph(
            f"INFORME TÉCNICO DE ANÁLISIS FORENSE WEB ({escape(result.case.case_number)})",
            h1,
        ),
        Spacer(1, 4 * mm),
        Paragraph("1. Información General del Caso", h2),
        Table(
            [
                ["Número / Nombre", f"{result.case.case_number} - {result.case.case_name}"],
                ["Investigador", result.case.investigator],
                ["Fecha del análisis", result.case.analysis_date],
                ["Tipo de evidencia", result.case.evidence_type],
                ["Descripción", result.case.description],
            ],
            colWidths=[42 * mm, 138 * mm],
            style=TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                ]
            ),
        ),
        Paragraph("2. Información de la Evidencia", h2),
        Table(
            [
                ["Evidencia", result.evidence.evidence_name],
                ["Tamaño (bytes)", f"{result.evidence.size_bytes:,}"],
                ["Sistema de archivos", result.evidence.filesystem_type],
                ["SO identificado", result.evidence.detected_os],
                ["Usuarios", ", ".join(result.evidence.users_found)],
                ["Navegadores", ", ".join(result.evidence.browsers_found)],
            ],
            colWidths=[42 * mm, 138 * mm],
            style=TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                ]
            ),
        ),
        Paragraph("3. Validación de Integridad (MD5 / SHA-1 / SHA-256)", h2),
    ]

    hash_rows = [["Archivo", "MD5", "SHA-256"]]
    for hr in result.hashes[:15]:
        hash_rows.append([hr.file_name, hr.md5, hr.sha256[:36] + "..."])
    story.append(
        Table(
            hash_rows,
            colWidths=[42 * mm, 64 * mm, 74 * mm],
            style=TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ]
            ),
        )
    )

    story.append(Paragraph("4. Metodología y 5. Herramientas Empleadas", h2))
    for tool in result.tools_used:
        story.append(Paragraph(f"• {escape(tool)}", body))

    story.append(Paragraph("6. Resultados del Análisis", h2))
    story.append(
        Paragraph(
            f"Visitas: {result.analytics.total_visits} | Dominios únicos: {result.analytics.unique_domains} | "
            f"Búsquedas: {result.analytics.total_searches} | Descargas: {result.analytics.total_downloads} | "
            f"Cookies: {result.analytics.total_cookies}",
            body,
        )
    )

    story.append(Paragraph("7. Hallazgos Relevantes", h2))
    for f in result.findings:
        story.append(Paragraph(f"<b>[{escape(f.severity)}] {escape(f.finding_id)} - {escape(f.title)}</b>", body))
        story.append(Paragraph(escape(f.description), body))

    story.append(Paragraph("8. Evidencia Gráfica", h2))
    for pstr in result.chart_paths.values():
        p = Path(pstr)
        if p.exists():
            story.append(Image(str(p), width=165 * mm, height=92 * mm))
            story.append(Spacer(1, 3 * mm))

    story.append(Paragraph("9. Conclusiones Técnicas", h2))
    for c in result.conclusions:
        story.append(Paragraph(f"• {escape(c)}", body))

    story.append(Paragraph("10. Anexos (Muestra Cronológica)", h2))
    tl_rows = [["Fecha UTC", "Tipo", "Navegador", "Resumen"]]
    for ev in result.timeline[:25]:
        tl_rows.append([ev.timestamp_utc, ev.event_type, ev.browser, ev.summary[:48]])
    story.append(
        Table(
            tl_rows,
            colWidths=[38 * mm, 22 * mm, 32 * mm, 88 * mm],
            style=TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ]
            ),
        )
    )

    doc.build(story)
    return output_path


def export_pdf_report(result: AnalysisResult, output_path: Path) -> Path:
    """Exporta el informe técnico forense a PDF (WeasyPrint con respaldo ReportLab)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_text = render_html_string(result)
    try:
        from weasyprint import HTML

        HTML(string=html_text, base_url=str(output_path.parent)).write_pdf(str(output_path))
        return output_path
    except Exception:
        return _export_pdf_reportlab(result, output_path)

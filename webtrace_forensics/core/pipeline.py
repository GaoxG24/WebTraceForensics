"""Orquestador principal del pipeline forense en 6 etapas."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from webtrace_forensics.analyzers.analytics import build_timeline_and_analytics
from webtrace_forensics.analyzers.browser_parser import parse_extracted_artifacts
from webtrace_forensics.analyzers.findings import generate_findings_and_conclusions
from webtrace_forensics.core import adb_adapter, evidence_id, tsk_adapter
from webtrace_forensics.core.integrity import compute_file_hashes
from webtrace_forensics.models import AnalysisResult, CaseInfo, HashRecord
from webtrace_forensics.reporting.charts import generate_all_charts

ProgressCallback = Callable[[int, str], None]


def run_forensic_pipeline(
    case: CaseInfo,
    source_mode: str,
    source_path: Path | None,
    work_dir: Path,
    adb_serial: str | None = None,
    custom_watchwords: list[str] | None = None,
    progress_cb: ProgressCallback | None = None,
) -> AnalysisResult:
    """Ejecuta de forma automatizada las etapas 1 a 5 y prepara las gráficas para la etapa 6."""

    def emit(pct: int, msg: str) -> None:
        if progress_cb is not None:
            progress_cb(pct, msg)

    work_dir.mkdir(parents=True, exist_ok=True)
    extract_dir = work_dir / "extracted_artifacts"
    charts_dir = work_dir / "charts"

    hashes: list[HashRecord] = []
    emit(10, "Etapa 3 (Pre-adquisición): Calculando hashes criptográficos de la evidencia origen...")
    if source_mode != "android_adb" and source_path is not None and source_path.is_file():
        hashes.append(
            compute_file_hashes(
                source_path,
                role="Imagen / Archivo de evidencia original",
                notes="Calculado antes de montar o extraer artefactos (solo lectura)",
            )
        )

    emit(25, "Etapa 2: Identificando evidencia y extrayendo artefactos en modo solo lectura...")
    ev_info = evidence_id.acquire_and_identify(
        source_mode=source_mode,
        source_path=source_path,
        work_dir=extract_dir,
        adb_serial=adb_serial,
    )

    emit(45, "Etapa 3: Verificando integridad (MD5, SHA-1, SHA-256) de artefactos extraídos...")
    for art in ev_info.extracted_artifacts:
        wpath = Path(art.working_path)
        if wpath.exists() and wpath.is_file():
            note = f"Inodo {art.inode}" if art.inode else f"{art.browser} ({art.profile_name})"
            hashes.append(
                compute_file_hashes(
                    wpath,
                    role=f"Artefacto extraído ({art.artifact_type})",
                    notes=note,
                )
            )

    emit(65, "Etapa 4: Analizando historial, búsquedas, descargas y cookies (pyhindsight + SQLite)...")
    visits, searches, downloads, cookies, parser_logs = parse_extracted_artifacts(
        ev_info.extracted_artifacts
    )
    ev_info.tool_logs.extend(parser_logs)

    emit(78, "Etapa 4: Correlacionando super-cronología web y métricas estadísticas...")
    timeline, analytics = build_timeline_and_analytics(visits, searches, downloads, cookies)

    emit(88, "Etapa 5: Evaluando reglas heurísticas y generando hallazgos investigativos...")
    findings, conclusions = generate_findings_and_conclusions(
        evidence=ev_info,
        visits=visits,
        searches=searches,
        downloads=downloads,
        cookies=cookies,
        analytics=analytics,
        custom_watchwords=custom_watchwords,
    )

    tools_used = [
        "WebTraceForensics Motor Propio (correlación temporal, búsquedas y heurísticas)",
        "Python sqlite3 (conexión URI inmutable ?mode=ro&immutable=1)",
        "pyhindsight (DFIR Chromium/Blink & Firefox artifact parser)",
    ]
    tsk_avail = tsk_adapter.available_tsk_tools()
    if ev_info.source_mode == "disk_image" or any(tsk_avail.values()):
        present = [k for k, v in tsk_avail.items() if v]
        tools_used.append(
            f"The Sleuth Kit ({', '.join(present) if present else 'fls/icat'})"
        )
    if ev_info.source_mode == "android_adb" or adb_adapter.is_adb_available():
        tools_used.append("Android Debug Bridge (ADB)")
    tools_used.extend(["Matplotlib (evidencia gráfica)", "Jinja2 + WeasyPrint / ReportLab (informes HTML/PDF)"])

    result = AnalysisResult(
        case=case,
        evidence=ev_info,
        hashes=hashes,
        visits=visits,
        searches=searches,
        downloads=downloads,
        cookies=cookies,
        timeline=timeline,
        analytics=analytics,
        findings=findings,
        tools_used=tools_used,
        conclusions=conclusions,
    )

    emit(95, "Generando visualizaciones gráficas de actividad web...")
    result.chart_paths = generate_all_charts(result, charts_dir)
    emit(100, "Análisis forense completado.")
    return result

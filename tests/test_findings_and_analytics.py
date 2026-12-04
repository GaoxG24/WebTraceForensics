"""Pruebas de Etapa 4 (correlación/métricas) y Etapa 5 (hallazgos investigativos)."""

from pathlib import Path

from webtrace_forensics.analyzers.analytics import build_timeline_and_analytics
from webtrace_forensics.analyzers.browser_parser import parse_extracted_artifacts
from webtrace_forensics.analyzers.findings import generate_findings_and_conclusions
from webtrace_forensics.core.evidence_id import identify_profile_directory

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PROFILES = ROOT / "sample_evidence" / "workstation_profiles"


def test_timeline_analytics_and_findings(tmp_path: Path) -> None:
    ev = identify_profile_directory(SAMPLE_PROFILES, tmp_path / "work")
    visits, searches, downloads, cookies, _ = parse_extracted_artifacts(ev.extracted_artifacts)

    timeline, analytics = build_timeline_and_analytics(visits, searches, downloads, cookies)
    assert analytics.total_visits == len(visits)
    assert analytics.total_downloads == len(downloads)
    assert analytics.total_timeline_events == len(timeline)
    assert analytics.off_hours_events >= 3
    assert len(analytics.top_domains) >= 5
    # Cronología ordenada ascendente por marca temporal
    epochs = [e.epoch_us for e in timeline if e.epoch_us > 0]
    assert epochs == sorted(epochs)

    findings, conclusions = generate_findings_and_conclusions(
        evidence=ev,
        visits=visits,
        searches=searches,
        downloads=downloads,
        cookies=cookies,
        analytics=analytics,
        custom_watchwords=["sysinternals"],
    )
    cats = {f.category for f in findings}
    assert "Descargas de Riesgo" in cats
    assert "Búsquedas Sospechosas" in cats
    assert "Posible Anti-Forense" in cats  # cookies huérfanas (.transfer.sh / .proton.me)
    assert "Canales de Exfiltración / Anonimato" in cats
    assert "Anomalía Temporal" in cats
    assert len(conclusions) >= 3

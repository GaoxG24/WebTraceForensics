"""Pruebas de Etapa 2 y Etapa 4: perfiles multi-navegador, búsquedas y pyhindsight."""

from pathlib import Path

from webtrace_forensics.analyzers.browser_parser import parse_extracted_artifacts
from webtrace_forensics.analyzers.search_extractor import extract_domain, extract_search_from_url
from webtrace_forensics.analyzers.timestamps import format_utc, prtime_to_dt, webkit_to_dt
from webtrace_forensics.core.evidence_id import identify_profile_directory

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PROFILES = ROOT / "sample_evidence" / "workstation_profiles"


def test_timestamp_and_search_extractors() -> None:
    wk = webkit_to_dt(13400000000000000)
    assert wk is not None and wk.year >= 2025
    pr = prtime_to_dt(1764000000000000)
    assert pr is not None and pr.year >= 2025
    assert format_utc(0) == "-"

    assert extract_domain("https://www.Google.com/search?q=hola") == "google.com"
    assert extract_search_from_url("https://www.google.com/search?q=borrar+historial") == (
        "Google",
        "borrar historial",
    )
    assert extract_search_from_url("https://duckduckgo.com/?q=evtx+windows") == (
        "DuckDuckGo",
        "evtx windows",
    )
    assert extract_search_from_url("https://www.youtube.com/results?search_query=hindsight+dfir") == (
        "YouTube",
        "hindsight dfir",
    )


def test_parse_sample_workstation_profiles(tmp_path: Path) -> None:
    ev = identify_profile_directory(SAMPLE_PROFILES, tmp_path / "work")
    assert ev.detected_os == "Windows"
    assert "carlos.mendoza" in ev.users_found
    assert any("Chrome" in b for b in ev.browsers_found)
    assert any("Edge" in b for b in ev.browsers_found)
    assert any("Firefox" in b for b in ev.browsers_found)

    visits, searches, downloads, cookies, logs = parse_extracted_artifacts(ev.extracted_artifacts)
    assert len(visits) >= 12
    assert len(searches) >= 4
    assert len(downloads) >= 4
    assert len(cookies) >= 5
    assert any("pyhindsight" in l for l in logs)
    assert any(d.file_name == "actualizador_critico.exe" for d in downloads)
    assert any(d.file_name == "exfil_script.ps1" for d in downloads)

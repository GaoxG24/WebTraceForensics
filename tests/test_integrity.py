"""Pruebas unitarias para Etapa 1 (Gestión del Caso) y Etapa 3 (Integridad / Hashes)."""

from pathlib import Path

from webtrace_forensics.core.case_manager import load_case, save_case, validate_case
from webtrace_forensics.core.integrity import compute_file_hashes, verify_copy_matches
from webtrace_forensics.models import CaseInfo


def test_case_validation_and_persistence(tmp_path: Path) -> None:
    bad = CaseInfo(case_number="", case_name="", investigator="", analysis_date="", evidence_type="")
    errors = validate_case(bad)
    assert len(errors) == 5

    good = CaseInfo(
        case_number="CASO-TEST-01",
        case_name="Prueba Unitaria",
        investigator="GaoxG24",
    )
    assert validate_case(good) == []

    saved = save_case(good, tmp_path / "caso.json")
    loaded = load_case(saved)
    assert loaded.case_number == "CASO-TEST-01"
    assert loaded.investigator == "GaoxG24"


def test_cryptographic_hashes_and_copy_verification(tmp_path: Path) -> None:
    orig = tmp_path / "evidencia.bin"
    orig.write_bytes(b"WebTraceForensics-ChainOfCustody-2026")
    copy_ok = tmp_path / "copia_ok.bin"
    copy_ok.write_bytes(b"WebTraceForensics-ChainOfCustody-2026")
    copy_bad = tmp_path / "copia_alterada.bin"
    copy_bad.write_bytes(b"WebTraceForensics-ALTERADO-2026")

    rec = compute_file_hashes(orig)
    assert len(rec.md5) == 32
    assert len(rec.sha1) == 40
    assert len(rec.sha256) == 64

    ok, _, _ = verify_copy_matches(orig, copy_ok)
    assert ok is True

    bad_ok, _, copy_rec = verify_copy_matches(orig, copy_bad)
    assert bad_ok is False
    assert copy_rec.verified is False

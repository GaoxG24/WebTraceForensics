"""Etapa 1: Gestión, validación y persistencia del caso forense."""

from __future__ import annotations

import json
from pathlib import Path

from webtrace_forensics.models import CaseInfo


def validate_case(case: CaseInfo) -> list[str]:
    """Valida los campos mínimos obligatorios exigidos en la Sección 5.1."""
    errors: list[str] = []
    if not case.case_number.strip():
        errors.append("El Número de caso es obligatorio.")
    if not case.case_name.strip():
        errors.append("El Nombre del caso es obligatorio.")
    if not case.investigator.strip():
        errors.append("El Investigador responsable es obligatorio.")
    if not case.analysis_date.strip():
        errors.append("La Fecha del análisis es obligatoria.")
    if not case.evidence_type.strip():
        errors.append("El Tipo de evidencia es obligatorio.")
    return errors


def save_case(case: CaseInfo, destination: Path) -> Path:
    """Guarda los metadatos del caso en formato JSON UTF-8."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(case.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return destination


def load_case(source: Path) -> CaseInfo:
    """Carga los metadatos de un caso desde un archivo JSON."""
    data = json.loads(source.read_text(encoding="utf-8"))
    return CaseInfo.from_dict(data)

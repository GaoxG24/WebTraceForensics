"""Etapa 3: Verificación criptográfica de integridad (MD5, SHA-1, SHA-256)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from webtrace_forensics.models import HashRecord

CHUNK_SIZE = 1024 * 1024  # 1 MiB para imágenes forenses grandes


def compute_file_hashes(
    path: Path,
    role: str = "Evidencia original",
    notes: str = "",
) -> HashRecord:
    """Calcula MD5, SHA-1 y SHA-256 en lectura por bloques (solo lectura)."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    total = 0

    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return HashRecord(
        file_name=path.name,
        file_path=str(path),
        size_bytes=total,
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        role=role,
        verified=True,
        notes=notes,
    )


def verify_copy_matches(original: Path, copy_path: Path) -> tuple[bool, HashRecord, HashRecord]:
    """Comprueba que una copia de trabajo coincide bit-a-bit con la evidencia original."""
    orig_h = compute_file_hashes(original, role="Evidencia original")
    copy_h = compute_file_hashes(copy_path, role="Copia de trabajo")
    matches = orig_h.sha256 == copy_h.sha256 and orig_h.md5 == copy_h.md5
    copy_h.verified = matches
    copy_h.notes = (
        "Integridad verificada contra archivo original"
        if matches
        else "ALERTA: discrepancia de hash frente al original"
    )
    return matches, orig_h, copy_h

"""Etapa 2: Identificación unificada de evidencia (imagen de disco, perfiles o ADB)."""

from __future__ import annotations

import shutil
from pathlib import Path

from webtrace_forensics.core import adb_adapter, tsk_adapter
from webtrace_forensics.core.tsk_adapter import (
    DISK_IMAGE_EXTENSIONS,
    TARGET_BROWSER_FILES,
    _infer_browser_from_path,
    _infer_os,
    _infer_user_and_profile,
)
from webtrace_forensics.models import EvidenceInfo, ExtractedArtifact


def _dir_size(root: Path) -> int:
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def identify_profile_directory(source_dir: Path, work_dir: Path) -> EvidenceInfo:
    """Identifica perfiles y bases de navegadores en un directorio sin modificar el original."""
    if not source_dir.exists():
        raise FileNotFoundError(f"La ruta de evidencia no existe: {source_dir}")

    files = [source_dir] if source_dir.is_file() else [p for p in source_dir.rglob("*") if p.is_file()]
    rel_paths: list[str] = []
    users_set: set[str] = set()
    browsers_set: set[str] = set()
    extracted: list[ExtractedArtifact] = []

    work_dir.mkdir(parents=True, exist_ok=True)
    logs: list[str] = [f"Exploración en modo solo lectura de {source_dir}"]

    for fpath in sorted(files):
        rel = fpath.name if source_dir.is_file() else str(fpath.relative_to(source_dir))
        rel_paths.append(rel)
        base_lower = fpath.name.lower()
        if base_lower not in TARGET_BROWSER_FILES:
            continue

        dest = work_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(fpath, dest)

        browser = _infer_browser_from_path(rel)
        user, profile = _infer_user_and_profile(rel)
        if user != "Usuario desconocido":
            users_set.add(user)
        browsers_set.add(browser)

        extracted.append(
            ExtractedArtifact(
                browser=browser,
                user_account=user,
                profile_name=profile,
                artifact_type=TARGET_BROWSER_FILES[base_lower],
                source_path=str(fpath),
                working_path=str(dest),
                size_bytes=fpath.stat().st_size,
            )
        )

    logs.append(f"Se copiaron {len(extracted)} artefacto(s) a copia de trabajo segura.")
    return EvidenceInfo(
        source_mode="profiles",
        evidence_name=source_dir.name,
        evidence_path=str(source_dir),
        size_bytes=source_dir.stat().st_size if source_dir.is_file() else _dir_size(source_dir),
        filesystem_type="Directorio lógico / Perfiles de navegador",
        partition_layout="No aplica (extracción lógica / dataset)",
        detected_os=_infer_os(rel_paths),
        users_found=sorted(users_set) or ["Perfil local"],
        browsers_found=sorted(browsers_set),
        relevant_info=(
            f"{len(extracted)} artefacto(s) de navegador detectados en {len(browsers_set)} familia(s)."
        ),
        extracted_artifacts=extracted,
        tool_logs=logs,
    )


def acquire_and_identify(
    source_mode: str,
    source_path: Path | None,
    work_dir: Path,
    adb_serial: str | None = None,
) -> EvidenceInfo:
    """Despachador único de Etapa 2 para imagen forense, perfiles o dispositivo Android ADB."""
    if source_mode == "android_adb":
        ev, _ = adb_adapter.attempt_adb_logical_extraction(work_dir, serial=adb_serial)
        # Reutilizar identificación de perfiles sobre lo que se haya podido extraer
        local_files = [p for p in work_dir.rglob("*") if p.is_file()]
        for lf in local_files:
            base_lower = lf.name.lower()
            if base_lower in TARGET_BROWSER_FILES:
                rel = str(lf.relative_to(work_dir))
                ev.extracted_artifacts.append(
                    ExtractedArtifact(
                        browser=_infer_browser_from_path(rel),
                        user_account="Android User 0",
                        profile_name="Default",
                        artifact_type=TARGET_BROWSER_FILES[base_lower],
                        source_path=f"adb://{adb_serial or 'device'}/{rel}",
                        working_path=str(lf),
                        size_bytes=lf.stat().st_size,
                    )
                )
        return ev

    if source_path is None:
        raise ValueError("Debe seleccionar una ruta de evidencia válida.")

    if source_mode == "disk_image" or (
        source_path.is_file() and source_path.suffix.lower() in DISK_IMAGE_EXTENSIONS
    ):
        return tsk_adapter.inspect_and_extract_image(source_path, work_dir)

    return identify_profile_directory(source_path, work_dir)

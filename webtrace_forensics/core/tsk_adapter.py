"""Adaptador forense para The Sleuth Kit (mmls, fsstat, fls, icat) y libewf (ewfinfo)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from webtrace_forensics.models import EvidenceInfo, ExtractedArtifact

DISK_IMAGE_EXTENSIONS = {".img", ".dd", ".raw", ".iso", ".e01", ".ex01", ".bin"}

TARGET_BROWSER_FILES = {
    "history": "History",
    "cookies": "Cookies",
    "web data": "Web Data",
    "bookmarks": "Bookmarks",
    "preferences": "Preferences",
    "local state": "Local State",
    "places.sqlite": "Places",
    "cookies.sqlite": "Cookies (Firefox)",
    "formhistory.sqlite": "Form History",
    "favicons.sqlite": "Favicons",
}

FLS_LINE_RE = re.compile(
    r"^(?P<ftype>[a-zA-Z\-/]+)\s+(?P<deleted>\*\s+)?(?P<inode>\d+(?:-\d+(?:-\d+)?)?)(?:\([^)]*\))?:\s+(?P<path>.+)$"
)


def available_tsk_tools() -> dict[str, bool]:
    """Comprueba qué binarios de The Sleuth Kit y EWF están disponibles en el sistema."""
    return {
        tool: shutil.which(tool) is not None
        for tool in ("mmls", "fsstat", "fls", "icat", "tsk_recover", "ewfinfo")
    }


def _run_cmd(args: list[str], timeout: int = 120) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def _run_cmd_bytes(args: list[str], timeout: int = 120) -> tuple[int, bytes, str]:
    proc = subprocess.run(args, capture_output=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace")


def _detect_partition_offsets(image_path: Path, logs: list[str]) -> tuple[list[int], str]:
    """Usa `mmls` para detectar particiones y offsets en sectores."""
    if shutil.which("mmls") is None:
        return [0], "No verificable (mmls no instalado)"

    rc, out, err = _run_cmd(["mmls", str(image_path)])
    if rc != 0 or not out.strip():
        logs.append(f"mmls sin tabla de particiones (se evaluará offset 0): {err.strip()}")
        return [0], "Volumen único / sin tabla de particiones (offset 0)"

    offsets: list[int] = []
    layout_lines: list[str] = []
    for line in out.splitlines():
        if line.strip().startswith(("DOS Partition", "GUID Partition", "MAC Partition")):
            layout_lines.append(line.strip())
        m = re.match(r"^\d{3}:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$", line.strip())
        if m:
            start_sector = int(m.group(1))
            desc = m.group(4).strip()
            low = desc.lower()
            if any(skip in low for skip in ("meta", "unallocated", "primary table", "safety table", "gpt header")):
                continue
            offsets.append(start_sector)
            layout_lines.append(f"Partición offset={start_sector}: {desc}")

    if not offsets:
        return [0], "Sin particiones de datos identificadas (offset 0)"
    return offsets, " | ".join(layout_lines[:4])


def _inspect_fsstat(image_path: Path, offset: int) -> tuple[str, str]:
    """Ejecuta `fsstat` para obtener el tipo de sistema de archivos y resumen técnico."""
    if shutil.which("fsstat") is None:
        return "Desconocido (fsstat no instalado)", ""

    args = ["fsstat"]
    if offset > 0:
        args.extend(["-o", str(offset)])
    args.append(str(image_path))
    rc, out, _ = _run_cmd(args)
    if rc != 0:
        return "", ""

    fs_type = "Desconocido"
    details: list[str] = []
    for line in out.splitlines():
        clean = line.strip()
        if clean.startswith("File System Type:"):
            fs_type = clean.split(":", 1)[1].strip()
        elif clean.startswith(("Volume Name:", "OEM Name:", "Volume ID:", "Last Mount Point:")):
            details.append(clean)
    return fs_type, "; ".join(details[:3])


def _infer_browser_from_path(rel_path: str) -> str:
    low = rel_path.lower()
    if "edge" in low:
        return "Microsoft Edge"
    if "brave" in low:
        return "Brave"
    if "opera" in low:
        return "Opera"
    if "vivaldi" in low:
        return "Vivaldi"
    if "firefox" in low or "mozilla" in low or low.endswith(".sqlite"):
        return "Mozilla Firefox"
    if "chrome" in low or "chromium" in low:
        return "Google Chrome"
    return "Chromium / Desconocido"


def _infer_user_and_profile(rel_path: str) -> tuple[str, str]:
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
    user = "Usuario desconocido"
    profile = "Default"
    for idx, seg in enumerate(parts):
        if seg.lower() in ("users", "home") and idx + 1 < len(parts):
            candidate = parts[idx + 1]
            if candidate.lower() not in ("public", "default", "all users"):
                user = candidate
                break
    for idx, seg in enumerate(parts):
        if seg.lower() in ("default", "profile 1", "profile 2", "profile 3"):
            profile = seg
            break
        if seg.lower() == "profiles" and idx + 1 < len(parts):
            profile = parts[idx + 1]
            break
    return user, profile


def _infer_os(all_paths: list[str]) -> str:
    joined = "\n".join(all_paths).lower()
    if "appdata/local" in joined or "appdata/roaming" in joined or "windows/system32" in joined or "users/" in joined:
        if "library/application support" in joined:
            return "macOS"
        return "Windows"
    if "library/application support" in joined:
        return "macOS"
    if "/home/" in joined or ".config/google-chrome" in joined or ".mozilla/firefox" in joined or "etc/passwd" in joined:
        return "Linux"
    return "No determinado"


def inspect_and_extract_image(image_path: Path, work_dir: Path) -> EvidenceInfo:
    """Identifica el sistema de archivos, SO, usuarios y extrae artefactos web vía TSK."""
    logs: list[str] = []
    tools = available_tsk_tools()
    if not tools.get("fls") or not tools.get("icat"):
        raise RuntimeError(
            "The Sleuth Kit (fls / icat) no está instalado o no se encuentra en PATH."
        )

    info = EvidenceInfo(
        source_mode="disk_image",
        evidence_name=image_path.name,
        evidence_path=str(image_path),
        size_bytes=image_path.stat().st_size if image_path.exists() else 0,
    )

    if image_path.suffix.lower() in {".e01", ".ex01"} and tools.get("ewfinfo"):
        rc, out, _ = _run_cmd(["ewfinfo", str(image_path)])
        if rc == 0 and out.strip():
            logs.append("ewfinfo ejecutado correctamente sobre contenedor EWF.")
            info.relevant_info = " | ".join(
                l.strip() for l in out.splitlines() if ":" in l
            )[:400]

    offsets, layout_desc = _detect_partition_offsets(image_path, logs)
    info.partition_layout = layout_desc

    all_paths: list[str] = []
    fs_types: list[str] = []
    fs_notes: list[str] = []
    users_set: set[str] = set()
    browsers_set: set[str] = set()
    extracted: list[ExtractedArtifact] = []

    work_dir.mkdir(parents=True, exist_ok=True)

    for offset in offsets:
        fs_type, fs_detail = _inspect_fsstat(image_path, offset)
        if fs_type:
            fs_types.append(fs_type)
        if fs_detail:
            fs_notes.append(fs_detail)

        fls_cmd = ["fls", "-r", "-p"]
        if offset > 0:
            fls_cmd.extend(["-o", str(offset)])
        fls_cmd.append(str(image_path))

        rc, fls_out, fls_err = _run_cmd(fls_cmd)
        if rc != 0:
            logs.append(f"fls offset={offset} falló: {fls_err.strip()}")
            continue

        logs.append(f"fls offset={offset} analizó {len(fls_out.splitlines())} entradas.")
        for raw_line in fls_out.splitlines():
            m = FLS_LINE_RE.match(raw_line.strip())
            if not m:
                continue
            ftype = m.group("ftype")
            is_deleted = bool(m.group("deleted"))
            inode = m.group("inode")
            rel_path = m.group("path").strip()
            all_paths.append(rel_path)

            # Detección de usuarios
            parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
            for idx, seg in enumerate(parts):
                if seg.lower() in ("users", "home") and idx + 1 < len(parts):
                    cand = parts[idx + 1]
                    if cand.lower() not in ("public", "default", "all users", "default user"):
                        users_set.add(cand)

            if not ftype.startswith("r/"):
                continue

            base_lower = Path(rel_path).name.lower()
            if base_lower not in TARGET_BROWSER_FILES:
                continue

            # Evitar archivos fuera de carpetas de navegador salvo DBs inequívocas
            low_path = rel_path.lower()
            is_browser_path = any(
                k in low_path
                for k in (
                    "chrome",
                    "chromium",
                    "edge",
                    "brave",
                    "opera",
                    "vivaldi",
                    "firefox",
                    "mozilla",
                    "user data",
                    "profiles",
                )
            )
            if not is_browser_path and base_lower in {"preferences", "cookies", "history"}:
                continue

            icat_cmd = ["icat"]
            if is_deleted:
                icat_cmd.append("-r")
            if offset > 0:
                icat_cmd.extend(["-o", str(offset)])
            icat_cmd.extend([str(image_path), inode])

            irc, payload, ierr = _run_cmd_bytes(icat_cmd)
            if irc != 0 or not payload:
                logs.append(f"icat inode={inode} ({rel_path}) omitido: {ierr.strip()}")
                continue

            safe_rel = rel_path.lstrip("/").replace("\\", "/")
            dest = work_dir / f"part_{offset}" / safe_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(payload)

            browser = _infer_browser_from_path(rel_path)
            user, profile = _infer_user_and_profile(rel_path)
            browsers_set.add(browser)
            extracted.append(
                ExtractedArtifact(
                    browser=browser,
                    user_account=user,
                    profile_name=profile,
                    artifact_type=TARGET_BROWSER_FILES[base_lower],
                    source_path=f"img:{rel_path}",
                    working_path=str(dest),
                    inode=inode,
                    size_bytes=len(payload),
                )
            )

    info.filesystem_type = ", ".join(dict.fromkeys(fs_types)) or "Desconocido"
    info.detected_os = _infer_os(all_paths)
    info.users_found = sorted(users_set)
    info.browsers_found = sorted(browsers_set)
    info.extracted_artifacts = extracted
    info.tool_logs = logs
    extra = "; ".join(dict.fromkeys(fs_notes))
    info.relevant_info = (
        f"{info.relevant_info} | {extra}".strip(" |")
        if info.relevant_info
        else (extra or f"{len(extracted)} artefacto(s) de navegador extraído(s) con TSK.")
    )
    return info

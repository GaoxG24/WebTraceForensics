"""Adaptador forense para dispositivos Android conectados mediante ADB."""

from __future__ import annotations

import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from webtrace_forensics.models import AndroidDeviceInfo, EvidenceInfo

KNOWN_ANDROID_BROWSERS = {
    "com.android.chrome": "Google Chrome (Android)",
    "com.chrome.beta": "Chrome Beta (Android)",
    "org.mozilla.firefox": "Mozilla Firefox (Android)",
    "com.microsoft.emmx": "Microsoft Edge (Android)",
    "com.brave.browser": "Brave Browser (Android)",
    "com.opera.browser": "Opera (Android)",
    "com.sec.android.app.sbrowser": "Samsung Internet",
    "com.duckduckgo.mobile.android": "DuckDuckGo Browser",
    "org.torproject.torbrowser": "Tor Browser",
}


def is_adb_available() -> bool:
    return shutil.which("adb") is not None


def _adb_cmd(args: list[str], serial: str | None = None, timeout: int = 12) -> tuple[int, str, str]:
    base = ["adb"]
    if serial:
        base.extend(["-s", serial])
    proc = subprocess.run(base + args, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def list_connected_devices() -> list[dict[str, str]]:
    """Lista dispositivos Android conectados y autorizados vía `adb devices -l`."""
    if not is_adb_available():
        return []
    rc, out, _ = _adb_cmd(["devices", "-l"], timeout=8)
    if rc != 0:
        return []
    devices: list[dict[str, str]] = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        serial = parts[0]
        state = parts[1] if len(parts) > 1 else "unknown"
        model = ""
        for tok in parts[2:]:
            if tok.startswith("model:"):
                model = tok.split(":", 1)[1]
        devices.append({"serial": serial, "state": state, "model": model})
    return devices


def inspect_android_device(serial: str | None = None) -> AndroidDeviceInfo:
    """Recopila todos los metadatos exigidos en la Sección 5.2 para dispositivos Android."""
    if not is_adb_available():
        raise RuntimeError("El binario `adb` no está instalado o no está en PATH.")

    def prop(name: str) -> str:
        rc, out, _ = _adb_cmd(["shell", "getprop", name], serial=serial)
        return out if rc == 0 and out else "N/D"

    rc_sn, sn_out, _ = _adb_cmd(["get-serialno"], serial=serial)
    serial_val = serial or (sn_out if rc_sn == 0 and sn_out else "N/D")

    rc_df, df_out, _ = _adb_cmd(["shell", "df", "-h", "/data"], serial=serial)
    storage_val = "N/D"
    if rc_df == 0 and len(df_out.splitlines()) >= 2:
        storage_val = " | ".join(df_out.splitlines()[-1].split()[:4])

    rc_pm, pm_out, _ = _adb_cmd(["shell", "pm", "list", "packages", "-3"], serial=serial, timeout=20)
    installed: list[str] = []
    if rc_pm == 0:
        for line in pm_out.splitlines():
            if line.startswith("package:"):
                installed.append(line.split(":", 1)[1].strip())

    # También revisar navegadores de sistema conocidos (ej. Chrome/Samsung Browser preinstalados)
    rc_all, all_out, _ = _adb_cmd(["shell", "pm", "list", "packages"], serial=serial, timeout=20)
    all_pkgs = (
        {l.split(":", 1)[1].strip() for l in all_out.splitlines() if l.startswith("package:")}
        if rc_all == 0
        else set(installed)
    )
    browsers = [
        f"{label} ({pkg})"
        for pkg, label in KNOWN_ANDROID_BROWSERS.items()
        if pkg in all_pkgs
    ]

    return AndroidDeviceInfo(
        brand=prop("ro.product.manufacturer"),
        model=prop("ro.product.model"),
        serial=serial_val,
        android_version=prop("ro.build.version.release"),
        sdk_level=prop("ro.build.version.sdk"),
        device_name=prop("ro.product.device"),
        storage_summary=storage_val,
        installed_apps=sorted(installed),
        browser_apps=browsers,
        acquisition_time=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )


def attempt_adb_logical_extraction(
    dest_dir: Path,
    serial: str | None = None,
) -> tuple[EvidenceInfo, list[str]]:
    """Intenta adquirir datos lógicos de Android por ADB (o guía al perito si falta root)."""
    dev = inspect_android_device(serial=serial)
    logs: list[str] = [
        f"ADB conectado a {dev.brand} {dev.model} (Android {dev.android_version}, serial {dev.serial})."
    ]
    dest_dir.mkdir(parents=True, exist_ok=True)

    # Rutas accesibles en dispositivos root/eng/userdebug o emuladores autorizados
    candidate_paths = [
        ("Chrome", "/data/data/com.android.chrome/app_chrome/Default/History"),
        ("Chrome", "/data/data/com.android.chrome/app_chrome/Default/Cookies"),
        ("Brave", "/data/data/com.brave.browser/app_chrome/Default/History"),
        ("Edge", "/data/data/com.microsoft.emmx/app_chrome/Default/History"),
    ]
    pulled = 0
    for browser_label, remote in candidate_paths:
        local_sub = dest_dir / browser_label / "Default"
        local_sub.mkdir(parents=True, exist_ok=True)
        local_file = local_sub / Path(remote).name
        rc, _, err = _adb_cmd(["pull", remote, str(local_file)], serial=serial, timeout=20)
        if rc == 0 and local_file.exists() and local_file.stat().st_size > 0:
            pulled += 1
            logs.append(f"Extraído {remote} -> {local_file.name}")
        else:
            if local_file.exists():
                local_file.unlink()
            logs.append(f"Sin acceso directo a {remote}: {err or 'Permiso ADB estándar restringido'}")

    ev = EvidenceInfo(
        source_mode="android_adb",
        evidence_name=f"{dev.brand} {dev.model} ({dev.serial})",
        evidence_path=f"adb://{dev.serial}",
        size_bytes=sum(p.stat().st_size for p in dest_dir.rglob("*") if p.is_file()),
        filesystem_type="Android /data (ADB lógico)",
        partition_layout="Dispositivo Android conectado vía USB/ADB",
        detected_os=f"Android {dev.android_version} (SDK {dev.sdk_level})",
        users_found=[dev.device_name],
        browsers_found=dev.browser_apps or ["Navegadores Android"],
        relevant_info=(
            f"Serie: {dev.serial} | Almacenamiento: {dev.storage_summary} | "
            f"Apps usuario: {len(dev.installed_apps)} | Extraídos directos: {pulled}"
        ),
        android_info=dev,
        tool_logs=logs,
    )
    return ev, logs

"""Etapa 5: Motor de reglas heurísticas y generación de hallazgos forenses + conclusiones."""

from __future__ import annotations

import ipaddress
import re

from webtrace_forensics.models import (
    AnalyticsSummary,
    BrowserVisit,
    CookieRecord,
    DownloadRecord,
    EvidenceInfo,
    Finding,
    SearchQuery,
)

HIGH_RISK_EXTENSIONS = (
    ".exe",
    ".msi",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".jar",
    ".sh",
    ".apk",
    ".scr",
    ".dll",
    ".hta",
)

DEFAULT_WATCHWORDS = (
    "borrar historial",
    "eliminar historial",
    "sin dejar rastro",
    "limpiar logs",
    "clear logs",
    "anti forensic",
    "antiforense",
    "exfiltr",
    "keylogger",
    "mimikatz",
    "reverse shell",
    "payload",
    "ransom",
    "anonfiles",
    "tor browser",
    "vpn gratis",
    "bypass",
    "credential",
    "contraseñas",
)

EXFIL_OR_PASTE_DOMAINS = (
    "pastebin.com",
    "mega.nz",
    "mediafire.com",
    "wetransfer.com",
    "transfer.sh",
    "anonfiles",
    "gofile.io",
    "pixeldrain.com",
    "ngrok",
    "trycloudflare.com",
    "proton.me",
    "protonmail",
    "temp-mail",
    "10minutemail",
    "duckdns.org",
    "raw.githubusercontent.com",
)


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def generate_findings_and_conclusions(
    evidence: EvidenceInfo,
    visits: list[BrowserVisit],
    searches: list[SearchQuery],
    downloads: list[DownloadRecord],
    cookies: list[CookieRecord],
    analytics: AnalyticsSummary,
    custom_watchwords: list[str] | None = None,
) -> tuple[list[Finding], list[str]]:
    """Identifica hallazgos relevantes y redacta conclusiones técnicas periciales."""
    findings: list[Finding] = []
    idx = 1

    def next_id() -> str:
        nonlocal idx
        val = f"H-{idx:03d}"
        idx += 1
        return val

    # 1. Descargas de archivos ejecutables, scripts o marcadas como peligrosas
    risky_dls = [
        d
        for d in downloads
        if d.file_name.lower().endswith(HIGH_RISK_EXTENSIONS) or d.danger_level != "Safe"
    ]
    if risky_dls:
        refs = [
            f"{d.timestamp_utc} | {d.file_name} ({d.browser}, {d.danger_level}) <- {d.url}"
            for d in risky_dls[:12]
        ]
        findings.append(
            Finding(
                finding_id=next_id(),
                severity="ALTA",
                category="Descargas de Riesgo",
                title=f"Detección de {len(risky_dls)} descarga(s) ejecutable(s) o de riesgo",
                description=(
                    "Se identificaron descargas de archivos binarios, scripts o elementos marcados "
                    "por el navegador como potencialmente peligrosos. Estos artefactos requieren "
                    "análisis de malware o verificación de ejecución en el sistema."
                ),
                evidence_refs=refs,
                recommendation="Correlacionar rutas destino con registros de ejecución (Prefetch/Amcache/EVTX) y verificar hashes en sandbox.",
            )
        )

    # 2. Búsquedas de interés investigativo o evasión forense
    terms = list(DEFAULT_WATCHWORDS)
    if custom_watchwords:
        terms.extend([w.strip().lower() for w in custom_watchwords if w.strip()])

    flagged_searches: list[SearchQuery] = []
    for s in searches:
        low_q = s.query.lower()
        if any(t in low_q for t in terms):
            flagged_searches.append(s)

    if flagged_searches:
        refs = [
            f"{s.timestamp_utc} | [{s.engine} - {s.browser}] \"{s.query}\""
            for s in flagged_searches[:12]
        ]
        findings.append(
            Finding(
                finding_id=next_id(),
                severity="ALTA",
                category="Búsquedas Sospechosas",
                title=f"Se detectaron {len(flagged_searches)} búsqueda(s) de interés investigativo",
                description=(
                    "Las consultas coinciden con términos asociados a técnicas de evasión, "
                    "borrado de rastros digitales, exfiltración de datos o herramientas ofensivas."
                ),
                evidence_refs=refs,
                recommendation="Establecer intención del usuario comparando las marcas temporales con descargas e inicios de sesión posteriores.",
            )
        )

    # 3. Posible borrado selectivo de historial: cookies huérfanas de sesión/rastreo
    visit_domains = {v.domain for v in visits if v.domain}
    orphan_hosts: dict[str, list[CookieRecord]] = {}
    for c in cookies:
        h = c.host.lstrip(".").lower()
        if not h:
            continue
        # Comprobar si el host o dominio padre aparece en historial de visitas
        parts = h.split(".")
        root_dom = ".".join(parts[-2:]) if len(parts) >= 2 else h
        matched = any(h in vd or root_dom in vd for vd in visit_domains)
        if not matched and c.category == "Autenticación / Sesión":
            orphan_hosts.setdefault(h, []).append(c)

    if orphan_hosts:
        refs = [
            f"{host} ({len(clist)} cookie(s) de sesión, última actividad {clist[0].last_access_utc})"
            for host, clist in list(orphan_hosts.items())[:12]
        ]
        findings.append(
            Finding(
                finding_id=next_id(),
                severity="ALTA",
                category="Posible Anti-Forense",
                title=f"Cookies huérfanas sin registro en historial ({len(orphan_hosts)} dominio(s))",
                description=(
                    "Existen cookies de autenticación o sesión activas para dominios que no figuran "
                    "en las tablas de URLs/visitas analizadas. Este desajuste suele indicar limpieza "
                    "selectiva del historial o navegación combinada con eliminación parcial."
                ),
                evidence_refs=refs,
                recommendation="Inspeccionar caché, sesiones restaurables, WAL residual o espacio no asignado de la imagen.",
            )
        )

    # 4. Visitas a servicios de exfiltración, pastebins, túneles o correo efímero
    exfil_visits = [
        v for v in visits if any(ed in v.domain for ed in EXFIL_OR_PASTE_DOMAINS)
    ]
    if exfil_visits:
        refs = [
            f"{v.timestamp_utc} | {v.domain} ({v.browser}) -> {v.url}"
            for v in exfil_visits[:12]
        ]
        findings.append(
            Finding(
                finding_id=next_id(),
                severity="MEDIA",
                category="Canales de Exfiltración / Anonimato",
                title=f"Interacción con servicios de compartición temporal/túneles ({len(exfil_visits)} visita(s))",
                description=(
                    "Se registraron accesos a plataformas de carga temporal de archivos, repositorios "
                    "raw, pastebins o mensajería cifrada efímera frecuentemente empleados en exfiltración."
                ),
                evidence_refs=refs,
                recommendation="Revisar logs de proxy/firewall corporativo y archivos recientes creados en el equipo.",
            )
        )

    # 5. Actividad nocturna o en horario atípico (00:00 - 05:59 UTC)
    if analytics.off_hours_events >= 3:
        findings.append(
            Finding(
                finding_id=next_id(),
                severity="MEDIA",
                category="Anomalía Temporal",
                title=f"Actividad significativa en horario atípico ({analytics.off_hours_events} eventos 00:00–05:59 UTC)",
                description=(
                    "Se detectó un volumen relevante de navegación durante horas de madrugada, lo cual "
                    "puede corresponder a accesos fuera de jornada laboral o sesiones automatizadas/remotas."
                ),
                evidence_refs=[f"Franja pico general: {analytics.peak_hour}"],
                recommendation="Contrastar estas marcas de tiempo con registros de autenticación RDP/SSH/EVTX.",
            )
        )

    # 6. Accesos directos a direcciones IP o recursos locales file://
    ip_or_local = [
        v for v in visits if _is_ip_host(v.domain) or v.url.startswith(("file://", "http://127.", "http://192.168."))
    ]
    if ip_or_local:
        refs = [f"{v.timestamp_utc} | {v.browser} -> {v.url}" for v in ip_or_local[:10]]
        findings.append(
            Finding(
                finding_id=next_id(),
                severity="BAJA",
                category="Accesos Directos / Red Interna",
                title=f"Navegación hacia IPs directas o archivos locales ({len(ip_or_local)} evento(s))",
                description=(
                    "El usuario accedió mediante direcciones IP numéricas o rutas locales file:// sin "
                    "resolución DNS convencional, patrón común en administración local o paneles internos."
                ),
                evidence_refs=refs,
                recommendation="Identificar los servicios internos o equipos correspondientes a las direcciones IP.",
            )
        )

    # Conclusiones técnicas automatizadas (Sección 7.9 del informe)
    high_n = sum(1 for f in findings if f.severity == "ALTA")
    med_n = sum(1 for f in findings if f.severity == "MEDIA")
    conclusions: list[str] = [
        (
            f"Se procesó la evidencia '{evidence.evidence_name}' ({evidence.filesystem_type}, "
            f"SO identificado: {evidence.detected_os}) en modalidad de solo lectura, extrayendo "
            f"{len(evidence.extracted_artifacts)} artefacto(s) de navegador sin alterar la fuente original."
        ),
        (
            f"El análisis combinado identificó {analytics.total_visits} visita(s) a "
            f"{analytics.unique_domains} dominio(s) distinto(s), {analytics.total_searches} "
            f"búsqueda(s) web, {analytics.total_downloads} descarga(s) y {analytics.total_cookies} cookie(s) "
            f"en el período comprendido entre {analytics.first_activity_utc} y {analytics.last_activity_utc}."
        ),
    ]
    if findings:
        conclusions.append(
            f"El motor de hallazgos clasificó {len(findings)} indicador(es) investigativo(s) "
            f"({high_n} de severidad ALTA y {med_n} de severidad MEDIA), recomendándose profundizar "
            f"la correlación con artefactos de sistema operativo (EVTX, Registro y Prefetch)."
        )
    else:
        conclusions.append(
            "No se identificaron patrones anómalos ni indicadores de riesgo críticos según las "
            "reglas heurísticas configuradas en la presente pericia."
        )

    return findings, conclusions

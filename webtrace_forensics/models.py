"""Modelos de datos estructurados para el pipeline forense de WebTraceForensics."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class CaseInfo:
    """Etapa 1: Información general del caso forense (Sección 5.1)."""

    case_number: str = "CASO-2026-004"
    case_name: str = "Investigación de Actividad Web y Posible Exfiltración"
    investigator: str = "GaoxG24 (Equipo UTP-FISC)"
    analysis_date: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    evidence_type: str = "Imagen forense de disco / Perfiles de navegadores"
    description: str = (
        "Análisis pericial del historial de navegación web, búsquedas, descargas y cookies "
        "para reconstruir la cronología de actividad del usuario."
    )
    observations: str = (
        "Evidencia procesada en modo solo lectura sobre copia de trabajo, preservando "
        "integridad criptográfica mediante hashes MD5, SHA-1 y SHA-256."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CaseInfo":
        valid = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in valid}
        return cls(**filtered)


@dataclass
class HashRecord:
    """Etapa 3: Registro de verificación de integridad criptográfica (Sección 5.3)."""

    file_name: str
    file_path: str
    size_bytes: int
    md5: str
    sha1: str
    sha256: str
    role: str = "Evidencia original"
    computed_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    verified: bool = True
    notes: str = ""


@dataclass
class AndroidDeviceInfo:
    """Etapa 2 (Columna B): Metadatos de dispositivo Android conectado vía ADB."""

    brand: str = "Desconocida"
    model: str = "Desconocido"
    serial: str = "N/D"
    android_version: str = "N/D"
    sdk_level: str = "N/D"
    device_name: str = "N/D"
    storage_summary: str = "N/D"
    installed_apps: list[str] = field(default_factory=list)
    browser_apps: list[str] = field(default_factory=list)
    acquisition_time: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )


@dataclass
class ExtractedArtifact:
    """Artefacto de navegador identificado o extraído desde la fuente de evidencia."""

    browser: str
    user_account: str
    profile_name: str
    artifact_type: str  # History, Cookies, Places, etc.
    source_path: str
    working_path: str
    inode: str | None = None
    size_bytes: int = 0


@dataclass
class EvidenceInfo:
    """Etapa 2: Información de identificación de la evidencia (Sección 5.2)."""

    source_mode: str = "profiles"  # disk_image | profiles | android_adb
    evidence_name: str = ""
    evidence_path: str = ""
    size_bytes: int = 0
    filesystem_type: str = "No aplica / Carpeta de perfiles"
    partition_layout: str = "No aplica"
    detected_os: str = "Desconocido"
    users_found: list[str] = field(default_factory=list)
    browsers_found: list[str] = field(default_factory=list)
    relevant_info: str = ""
    android_info: AndroidDeviceInfo | None = None
    extracted_artifacts: list[ExtractedArtifact] = field(default_factory=list)
    tool_logs: list[str] = field(default_factory=list)


@dataclass
class BrowserVisit:
    """Registro unificado de visita URL en historial web."""

    timestamp_utc: str
    epoch_us: int
    browser: str
    profile: str
    user_account: str
    url: str
    domain: str
    title: str
    visit_count: int = 1
    typed_count: int = 0
    transition_type: str = "link"
    source_engine: str = "SQLite"


@dataclass
class SearchQuery:
    """Búsqueda web extraída desde motores de búsqueda o tablas de términos."""

    timestamp_utc: str
    epoch_us: int
    browser: str
    profile: str
    engine: str
    query: str
    url: str


@dataclass
class DownloadRecord:
    """Registro forense de descarga de archivos."""

    timestamp_utc: str
    epoch_us: int
    browser: str
    profile: str
    file_name: str
    target_path: str
    url: str
    domain: str
    total_bytes: int = 0
    received_bytes: int = 0
    state: str = "Complete"
    danger_level: str = "Safe"
    mime_type: str = ""


@dataclass
class CookieRecord:
    """Registro forense de cookie almacenada."""

    creation_utc: str
    last_access_utc: str
    expires_utc: str
    browser: str
    profile: str
    host: str
    name: str
    path: str = "/"
    is_secure: bool = False
    is_http_only: bool = False
    category: str = "General"


@dataclass
class TimelineEvent:
    """Evento unificado de cronología forense web (visita, búsqueda, descarga, cookie)."""

    timestamp_utc: str
    epoch_us: int
    event_type: str  # Visita | Búsqueda | Descarga | Cookie
    browser: str
    domain: str
    summary: str
    detail: str
    risk_tag: str = "Normal"


@dataclass
class DomainStat:
    """Estadística agregada por dominio visitado."""

    domain: str
    visit_count: int
    unique_urls: int
    downloads_count: int = 0
    searches_count: int = 0
    first_seen_utc: str = "-"
    last_seen_utc: str = "-"


@dataclass
class Finding:
    """Etapa 5: Hallazgo investigativo clasificado por severidad."""

    finding_id: str
    severity: str  # ALTA | MEDIA | BAJA
    category: str
    title: str
    description: str
    evidence_refs: list[str] = field(default_factory=list)
    recommendation: str = ""


@dataclass
class AnalyticsSummary:
    """Resultados estadísticos agregados de la evidencia web."""

    total_visits: int = 0
    unique_urls: int = 0
    unique_domains: int = 0
    total_searches: int = 0
    total_downloads: int = 0
    total_cookies: int = 0
    total_timeline_events: int = 0
    first_activity_utc: str = "N/D"
    last_activity_utc: str = "N/D"
    peak_hour: str = "N/D"
    off_hours_events: int = 0
    top_domains: list[DomainStat] = field(default_factory=list)
    hourly_counts: dict[int, int] = field(default_factory=dict)
    daily_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    browser_counts: dict[str, int] = field(default_factory=dict)


@dataclass
class AnalysisResult:
    """Resultado integral del pipeline de las 6 etapas forenses."""

    case: CaseInfo
    evidence: EvidenceInfo
    hashes: list[HashRecord] = field(default_factory=list)
    visits: list[BrowserVisit] = field(default_factory=list)
    searches: list[SearchQuery] = field(default_factory=list)
    downloads: list[DownloadRecord] = field(default_factory=list)
    cookies: list[CookieRecord] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    analytics: AnalyticsSummary = field(default_factory=AnalyticsSummary)
    findings: list[Finding] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    conclusions: list[str] = field(default_factory=list)
    chart_paths: dict[str, str] = field(default_factory=dict)

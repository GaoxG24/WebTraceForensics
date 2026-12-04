"""Motor de correlación temporal, estadísticas de dominios y línea de tiempo unificada."""

from __future__ import annotations

from collections import Counter, defaultdict

from webtrace_forensics.analyzers.timestamps import epoch_date_str, epoch_hour, format_utc
from webtrace_forensics.models import (
    AnalyticsSummary,
    BrowserVisit,
    CookieRecord,
    DomainStat,
    DownloadRecord,
    SearchQuery,
    TimelineEvent,
)

OFF_HOURS = {0, 1, 2, 3, 4, 5}


def build_timeline_and_analytics(
    visits: list[BrowserVisit],
    searches: list[SearchQuery],
    downloads: list[DownloadRecord],
    cookies: list[CookieRecord],
) -> tuple[list[TimelineEvent], AnalyticsSummary]:
    """Construye la super-cronología unificada y métricas estadísticas de navegación."""
    timeline: list[TimelineEvent] = []
    hourly: Counter[int] = Counter({h: 0 for h in range(24)})
    daily: dict[str, dict[str, int]] = defaultdict(lambda: {"visits": 0, "searches": 0, "downloads": 0})
    browser_counts: Counter[str] = Counter()

    domain_visits: Counter[str] = Counter()
    domain_urls: dict[str, set[str]] = defaultdict(set)
    domain_downloads: Counter[str] = Counter()
    domain_searches: Counter[str] = Counter()
    domain_first: dict[str, int] = {}
    domain_last: dict[str, int] = {}

    off_hours_events = 0

    for v in visits:
        browser_counts[v.browser] += 1
        hr = epoch_hour(v.epoch_us)
        is_off = hr in OFF_HOURS if hr is not None else False
        if hr is not None:
            hourly[hr] += 1
            if is_off:
                off_hours_events += 1
        dstr = epoch_date_str(v.epoch_us)
        if dstr:
            daily[dstr]["visits"] += 1

        if v.domain:
            domain_visits[v.domain] += 1
            domain_urls[v.domain].add(v.url)
            if v.epoch_us > 0:
                if v.domain not in domain_first or v.epoch_us < domain_first[v.domain]:
                    domain_first[v.domain] = v.epoch_us
                if v.domain not in domain_last or v.epoch_us > domain_last[v.domain]:
                    domain_last[v.domain] = v.epoch_us

        timeline.append(
            TimelineEvent(
                timestamp_utc=v.timestamp_utc,
                epoch_us=v.epoch_us,
                event_type="Visita",
                browser=v.browser,
                domain=v.domain or "-",
                summary=v.title,
                detail=f"{v.url} [{v.transition_type}]",
                risk_tag="Horario atípico" if is_off else "Normal",
            )
        )

    for s in searches:
        hr = epoch_hour(s.epoch_us)
        if hr is not None:
            hourly[hr] += 1
        dstr = epoch_date_str(s.epoch_us)
        if dstr:
            daily[dstr]["searches"] += 1
        dom = s.engine
        if dom:
            domain_searches[dom] += 1
        timeline.append(
            TimelineEvent(
                timestamp_utc=s.timestamp_utc,
                epoch_us=s.epoch_us,
                event_type="Búsqueda",
                browser=s.browser,
                domain=s.engine,
                summary=f'"{s.query}"',
                detail=s.url,
                risk_tag="Consulta",
            )
        )

    for d in downloads:
        hr = epoch_hour(d.epoch_us)
        if hr is not None:
            hourly[hr] += 1
        dstr = epoch_date_str(d.epoch_us)
        if dstr:
            daily[dstr]["downloads"] += 1
        if d.domain:
            domain_downloads[d.domain] += 1
        risk = "Riesgo" if d.danger_level != "Safe" or d.file_name.lower().endswith(
            (".exe", ".msi", ".ps1", ".bat", ".vbs", ".sh", ".apk", ".scr", ".dll")
        ) else "Normal"
        timeline.append(
            TimelineEvent(
                timestamp_utc=d.timestamp_utc,
                epoch_us=d.epoch_us,
                event_type="Descarga",
                browser=d.browser,
                domain=d.domain or "-",
                summary=f"{d.file_name} ({d.state})",
                detail=f"{d.url} -> {d.target_path}",
                risk_tag=risk,
            )
        )

    for c in cookies:
        browser_counts[c.browser] += 0  # asegurar presencia si solo hay cookies

    timeline.sort(key=lambda e: e.epoch_us)

    valid_epochs = [e.epoch_us for e in timeline if e.epoch_us > 0]
    first_act = format_utc(min(valid_epochs)) if valid_epochs else "N/D"
    last_act = format_utc(max(valid_epochs)) if valid_epochs else "N/D"

    peak_h_val = max(hourly.items(), key=lambda kv: kv[1]) if any(hourly.values()) else None
    peak_hour_str = (
        f"{peak_h_val[0]:02d}:00 - {peak_h_val[0]:02d}:59 UTC ({peak_h_val[1]} eventos)"
        if peak_h_val and peak_h_val[1] > 0
        else "N/D"
    )

    top_domains: list[DomainStat] = []
    for dom, vcount in domain_visits.most_common(25):
        top_domains.append(
            DomainStat(
                domain=dom,
                visit_count=vcount,
                unique_urls=len(domain_urls[dom]),
                downloads_count=domain_downloads.get(dom, 0),
                searches_count=domain_searches.get(dom, 0),
                first_seen_utc=format_utc(domain_first.get(dom, 0)),
                last_seen_utc=format_utc(domain_last.get(dom, 0)),
            )
        )

    summary = AnalyticsSummary(
        total_visits=len(visits),
        unique_urls=len({v.url for v in visits}),
        unique_domains=len(domain_visits),
        total_searches=len(searches),
        total_downloads=len(downloads),
        total_cookies=len(cookies),
        total_timeline_events=len(timeline),
        first_activity_utc=first_act,
        last_activity_utc=last_act,
        peak_hour=peak_hour_str,
        off_hours_events=off_hours_events,
        top_domains=top_domains,
        hourly_counts=dict(sorted(hourly.items())),
        daily_counts={k: daily[k] for k in sorted(daily.keys())},
        browser_counts=dict(browser_counts),
    )
    return timeline, summary

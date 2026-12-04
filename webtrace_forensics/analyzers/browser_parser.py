"""Motor de análisis forense multi-navegador: integra `pyhindsight` + SQLite read-only."""

from __future__ import annotations

import logging
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from webtrace_forensics.analyzers.search_extractor import extract_domain, extract_search_from_url
from webtrace_forensics.analyzers.timestamps import (
    dt_to_epoch_us,
    format_utc,
    prtime_to_dt,
    webkit_to_dt,
)
from webtrace_forensics.models import (
    BrowserVisit,
    CookieRecord,
    DownloadRecord,
    ExtractedArtifact,
    SearchQuery,
)

log = logging.getLogger(__name__)

# Códigos de transición de páginas Chromium (core transition mask 0xFF)
CHROMIUM_TRANSITIONS = {
    0: "link",
    1: "typed",
    2: "auto_bookmark",
    3: "auto_subframe",
    4: "manual_subframe",
    5: "generated",
    6: "auto_toplevel",
    7: "form_submit",
    8: "reload",
    9: "keyword",
    10: "keyword_generated",
}

CHROMIUM_DANGER_TYPES = {
    0: "Safe",
    1: "Dangerous File",
    2: "Dangerous URL",
    3: "Dangerous Content",
    4: "Maybe Dangerous",
    5: "Uncommon Content",
    6: "User Validated",
    7: "Dangerous Host",
    8: "Potentially Unwanted",
}

CHROMIUM_DOWNLOAD_STATES = {
    0: "In Progress",
    1: "Complete",
    2: "Cancelled",
    3: "Interrupted",
}


def _open_sqlite_ro(db_path: Path) -> sqlite3.Connection:
    uri = f"file:{db_path.resolve()}?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def _decode_chromium_transition(raw_val: int | None) -> str:
    if raw_val is None:
        return "link"
    return CHROMIUM_TRANSITIONS.get(int(raw_val) & 0xFF, f"other({raw_val})")


def _classify_cookie(name: str, host: str, is_http_only: bool) -> str:
    low_n = name.lower()
    low_h = host.lower()
    if any(k in low_n for k in ("sess", "sid", "auth", "token", "jwt", "login", "csrf", "xsrf")) or is_http_only:
        return "Autenticación / Sesión"
    if any(k in low_n for k in ("_ga", "_gid", "_fbp", "utm", "track", "ads", "id", "uid")) or any(
        k in low_h for k in ("doubleclick", "analytics", "facebook", "ads")
    ):
        return "Rastreo / Analítica"
    return "Preferencias / Técnica"


def _parse_chromium_history(
    art: ExtractedArtifact,
    visits_out: list[BrowserVisit],
    searches_out: list[SearchQuery],
    downloads_out: list[DownloadRecord],
    seen_searches: set[tuple[str, int]],
) -> None:
    db_path = Path(art.working_path)
    if not db_path.exists():
        return
    conn = _open_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        tables = {
            r[0].lower()
            for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }

        if "urls" in tables and "visits" in tables:
            rows = cur.execute(
                """
                SELECT u.id, u.url, COALESCE(u.title, '') AS title,
                       COALESCE(u.visit_count, 1) AS visit_count,
                       COALESCE(u.typed_count, 0) AS typed_count,
                       v.visit_time, COALESCE(v.transition, 0) AS transition
                FROM visits v
                JOIN urls u ON v.url = u.id
                ORDER BY v.visit_time ASC
                """
            ).fetchall()
            for r in rows:
                dt = webkit_to_dt(r["visit_time"])
                ep_us = dt_to_epoch_us(dt)
                url = r["url"] or ""
                domain = extract_domain(url)
                visits_out.append(
                    BrowserVisit(
                        timestamp_utc=format_utc(ep_us),
                        epoch_us=ep_us,
                        browser=art.browser,
                        profile=art.profile_name,
                        user_account=art.user_account,
                        url=url,
                        domain=domain,
                        title=r["title"] or "(Sin título)",
                        visit_count=int(r["visit_count"] or 1),
                        typed_count=int(r["typed_count"] or 0),
                        transition_type=_decode_chromium_transition(r["transition"]),
                        source_engine="SQLite Chromium",
                    )
                )
                if found := extract_search_from_url(url):
                    eng, qtxt = found
                    key = (qtxt.lower(), ep_us // 1_000_000)
                    if key not in seen_searches:
                        seen_searches.add(key)
                        searches_out.append(
                            SearchQuery(
                                timestamp_utc=format_utc(ep_us),
                                epoch_us=ep_us,
                                browser=art.browser,
                                profile=art.profile_name,
                                engine=eng,
                                query=qtxt,
                                url=url,
                            )
                        )
        elif "urls" in tables:
            for r in cur.execute("SELECT url, title, visit_count, typed_count, last_visit_time FROM urls"):
                dt = webkit_to_dt(r["last_visit_time"])
                ep_us = dt_to_epoch_us(dt)
                url = r["url"] or ""
                visits_out.append(
                    BrowserVisit(
                        timestamp_utc=format_utc(ep_us),
                        epoch_us=ep_us,
                        browser=art.browser,
                        profile=art.profile_name,
                        user_account=art.user_account,
                        url=url,
                        domain=extract_domain(url),
                        title=r["title"] or "(Sin título)",
                        visit_count=int(r["visit_count"] or 1),
                        typed_count=int(r["typed_count"] or 0),
                        source_engine="SQLite Chromium",
                    )
                )

        if "keyword_search_terms" in tables and "urls" in tables:
            qrows = cur.execute(
                """
                SELECT k.term, u.url, u.last_visit_time
                FROM keyword_search_terms k
                JOIN urls u ON k.url_id = u.id
                """
            ).fetchall()
            for r in qrows:
                term = (r["term"] or "").strip()
                if not term:
                    continue
                ep_us = dt_to_epoch_us(webkit_to_dt(r["last_visit_time"]))
                url = r["url"] or ""
                eng_res = extract_search_from_url(url)
                eng = eng_res[0] if eng_res else (extract_domain(url) or "Omnibox")
                key = (term.lower(), ep_us // 1_000_000)
                if key not in seen_searches:
                    seen_searches.add(key)
                    searches_out.append(
                        SearchQuery(
                            timestamp_utc=format_utc(ep_us),
                            epoch_us=ep_us,
                            browser=art.browser,
                            profile=art.profile_name,
                            engine=eng,
                            query=term,
                            url=url,
                        )
                    )

        if "downloads" in tables:
            cols = {c[1].lower() for c in cur.execute("PRAGMA table_info(downloads)").fetchall()}
            chain_map: dict[int, str] = {}
            if "downloads_url_chains" in tables:
                for cr in cur.execute("SELECT id, url FROM downloads_url_chains ORDER BY chain_index DESC"):
                    chain_map.setdefault(int(cr["id"]), cr["url"] or "")

            drows = cur.execute("SELECT * FROM downloads").fetchall()
            for r in drows:
                did = int(r["id"]) if "id" in cols else 0
                target = r["target_path"] if "target_path" in cols else (r["current_path"] if "current_path" in cols else "")
                target = target or ""
                fname = Path(target.replace("\\", "/")).name or "desconocido"
                url = (
                    (r["tab_url"] if "tab_url" in cols and r["tab_url"] else None)
                    or chain_map.get(did)
                    or (r["site_url"] if "site_url" in cols else "")
                    or ""
                )
                if not url and "referrer" in cols and r["referrer"]:
                    url = r["referrer"]
                start_t = r["start_time"] if "start_time" in cols else 0
                ep_us = dt_to_epoch_us(webkit_to_dt(start_t))
                state_raw = r["state"] if "state" in cols else 1
                danger_raw = r["danger_type"] if "danger_type" in cols else 0
                mime = r["mime_type"] if "mime_type" in cols else ""
                downloads_out.append(
                    DownloadRecord(
                        timestamp_utc=format_utc(ep_us),
                        epoch_us=ep_us,
                        browser=art.browser,
                        profile=art.profile_name,
                        file_name=fname,
                        target_path=target,
                        url=url,
                        domain=extract_domain(url),
                        total_bytes=int((r["total_bytes"] if "total_bytes" in cols else 0) or 0),
                        received_bytes=int((r["received_bytes"] if "received_bytes" in cols else 0) or 0),
                        state=CHROMIUM_DOWNLOAD_STATES.get(int(state_raw or 0), str(state_raw)),
                        danger_level=CHROMIUM_DANGER_TYPES.get(int(danger_raw or 0), str(danger_raw)),
                        mime_type=mime or "",
                    )
                )
    finally:
        conn.close()


def _parse_chromium_cookies(art: ExtractedArtifact, cookies_out: list[CookieRecord]) -> None:
    db_path = Path(art.working_path)
    if not db_path.exists():
        return
    conn = _open_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        tables = {
            r[0].lower()
            for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "cookies" not in tables:
            return
        cols = {c[1].lower() for c in cur.execute("PRAGMA table_info(cookies)").fetchall()}
        for r in cur.execute("SELECT * FROM cookies").fetchall():
            host = (r["host_key"] if "host_key" in cols else "") or ""
            name = (r["name"] if "name" in cols else "") or ""
            path_v = (r["path"] if "path" in cols else "/") or "/"
            c_us = dt_to_epoch_us(webkit_to_dt(r["creation_utc"] if "creation_utc" in cols else 0))
            la_us = dt_to_epoch_us(webkit_to_dt(r["last_access_utc"] if "last_access_utc" in cols else 0))
            ex_us = dt_to_epoch_us(webkit_to_dt(r["expires_utc"] if "expires_utc" in cols else 0))
            sec = bool(r["is_secure"] if "is_secure" in cols else 0)
            http_o = bool(r["is_httponly"] if "is_httponly" in cols else 0)
            cookies_out.append(
                CookieRecord(
                    creation_utc=format_utc(c_us),
                    last_access_utc=format_utc(la_us),
                    expires_utc=format_utc(ex_us),
                    browser=art.browser,
                    profile=art.profile_name,
                    host=host.lstrip(".").lower(),
                    name=name,
                    path=path_v,
                    is_secure=sec,
                    is_http_only=http_o,
                    category=_classify_cookie(name, host, http_o),
                )
            )
    finally:
        conn.close()


def _parse_firefox_places(
    art: ExtractedArtifact,
    visits_out: list[BrowserVisit],
    searches_out: list[SearchQuery],
    downloads_out: list[DownloadRecord],
    seen_searches: set[tuple[str, int]],
) -> None:
    db_path = Path(art.working_path)
    if not db_path.exists():
        return
    conn = _open_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        tables = {
            r[0].lower()
            for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        ff_transitions = {
            1: "link",
            2: "typed",
            3: "bookmark",
            4: "embed",
            5: "redirect_perm",
            6: "redirect_temp",
            7: "download",
            8: "framed_link",
            9: "reload",
        }

        if "moz_places" in tables and "moz_historyvisits" in tables:
            rows = cur.execute(
                """
                SELECT p.url, COALESCE(p.title, '') AS title,
                       COALESCE(p.visit_count, 1) AS visit_count,
                       COALESCE(p.typed, 0) AS typed,
                       v.visit_date, COALESCE(v.visit_type, 1) AS visit_type
                FROM moz_historyvisits v
                JOIN moz_places p ON v.place_id = p.id
                ORDER BY v.visit_date ASC
                """
            ).fetchall()
            for r in rows:
                ep_us = dt_to_epoch_us(prtime_to_dt(r["visit_date"]))
                url = r["url"] or ""
                vtype = int(r["visit_type"] or 1)
                visits_out.append(
                    BrowserVisit(
                        timestamp_utc=format_utc(ep_us),
                        epoch_us=ep_us,
                        browser=art.browser,
                        profile=art.profile_name,
                        user_account=art.user_account,
                        url=url,
                        domain=extract_domain(url),
                        title=r["title"] or "(Sin título)",
                        visit_count=int(r["visit_count"] or 1),
                        typed_count=int(r["typed"] or 0),
                        transition_type=ff_transitions.get(vtype, str(vtype)),
                        source_engine="SQLite Firefox places.sqlite",
                    )
                )
                if found := extract_search_from_url(url):
                    eng, qtxt = found
                    key = (qtxt.lower(), ep_us // 1_000_000)
                    if key not in seen_searches:
                        seen_searches.add(key)
                        searches_out.append(
                            SearchQuery(
                                timestamp_utc=format_utc(ep_us),
                                epoch_us=ep_us,
                                browser=art.browser,
                                profile=art.profile_name,
                                engine=eng,
                                query=qtxt,
                                url=url,
                            )
                        )

        if "moz_inputhistory" in tables and "moz_places" in tables:
            for r in cur.execute(
                "SELECT i.input, p.url, p.last_visit_date FROM moz_inputhistory i JOIN moz_places p ON i.place_id = p.id"
            ).fetchall():
                term = (r["input"] or "").strip()
                if not term:
                    continue
                ep_us = dt_to_epoch_us(prtime_to_dt(r["last_visit_date"]))
                url = r["url"] or ""
                key = (term.lower(), ep_us // 1_000_000)
                if key not in seen_searches:
                    seen_searches.add(key)
                    searches_out.append(
                        SearchQuery(
                            timestamp_utc=format_utc(ep_us),
                            epoch_us=ep_us,
                            browser=art.browser,
                            profile=art.profile_name,
                            engine="Firefox Input History",
                            query=term,
                            url=url,
                        )
                    )

        # Anotaciones de descarga en Firefox (`moz_annos` + `moz_anno_attributes`)
        if "moz_annos" in tables and "moz_anno_attributes" in tables and "moz_places" in tables:
            ann_rows = cur.execute(
                """
                SELECT a.place_id, p.url, a.content, a.dateAdded, attr.name AS attr_name
                FROM moz_annos a
                JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id
                JOIN moz_places p ON a.place_id = p.id
                WHERE attr.name LIKE 'downloads/%'
                """
            ).fetchall()
            grouped: dict[int, dict[str, Any]] = {}
            for r in ann_rows:
                pid = int(r["place_id"])
                slot = grouped.setdefault(pid, {"url": r["url"] or "", "date": r["dateAdded"]})
                slot[r["attr_name"]] = r["content"]
            for g in grouped.values():
                dest = str(g.get("downloads/destinationFileURI", ""))
                clean_dest = dest.replace("file:///", "").replace("file://", "")
                fname = Path(clean_dest.replace("\\", "/")).name or Path(g["url"]).name or "descarga"
                ep_us = dt_to_epoch_us(prtime_to_dt(g.get("date")))
                downloads_out.append(
                    DownloadRecord(
                        timestamp_utc=format_utc(ep_us),
                        epoch_us=ep_us,
                        browser=art.browser,
                        profile=art.profile_name,
                        file_name=fname,
                        target_path=clean_dest or dest,
                        url=g["url"],
                        domain=extract_domain(g["url"]),
                        total_bytes=0,
                        received_bytes=0,
                        state="Complete",
                        danger_level="Safe",
                    )
                )
    finally:
        conn.close()


def _parse_firefox_cookies(art: ExtractedArtifact, cookies_out: list[CookieRecord]) -> None:
    db_path = Path(art.working_path)
    if not db_path.exists():
        return
    conn = _open_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        tables = {
            r[0].lower()
            for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "moz_cookies" not in tables:
            return
        cols = {c[1].lower() for c in cur.execute("PRAGMA table_info(moz_cookies)").fetchall()}
        for r in cur.execute("SELECT * FROM moz_cookies").fetchall():
            host = (r["host"] if "host" in cols else "") or ""
            name = (r["name"] if "name" in cols else "") or ""
            path_v = (r["path"] if "path" in cols else "/") or "/"
            c_us = dt_to_epoch_us(prtime_to_dt(r["creationTime"] if "creationTime" in cols else 0))
            la_us = dt_to_epoch_us(prtime_to_dt(r["lastAccessed"] if "lastAccessed" in cols else 0))
            ex_us = dt_to_epoch_us(prtime_to_dt(r["expiry"] if "expiry" in cols else 0))
            sec = bool(r["isSecure"] if "isSecure" in cols else 0)
            http_o = bool(r["isHttpOnly"] if "isHttpOnly" in cols else 0)
            cookies_out.append(
                CookieRecord(
                    creation_utc=format_utc(c_us),
                    last_access_utc=format_utc(la_us),
                    expires_utc=format_utc(ex_us),
                    browser=art.browser,
                    profile=art.profile_name,
                    host=host.lstrip(".").lower(),
                    name=name,
                    path=path_v,
                    is_secure=sec,
                    is_http_only=http_o,
                    category=_classify_cookie(name, host, http_o),
                )
            )
    finally:
        conn.close()


def _run_pyhindsight_enrichment(
    profile_dirs: set[Path],
    visits_out: list[BrowserVisit],
    downloads_out: list[DownloadRecord],
    cookies_out: list[CookieRecord],
    searches_out: list[SearchQuery],
    seen_searches: set[tuple[str, int]],
) -> tuple[bool, int, list[str]]:
    """Integra la biblioteca DFIR `pyhindsight` sobre carpetas de perfiles detectadas."""
    logs: list[str] = []
    try:
        from pyhindsight.analysis import AnalysisSession
    except Exception as exc:
        return False, 0, [f"pyhindsight no disponible: {exc}"]

    existing_visit_keys = {
        (v.url, v.epoch_us // 1_000_000) for v in visits_out if v.epoch_us > 0
    }
    existing_dl_keys = {
        (d.file_name.lower(), d.url) for d in downloads_out
    }
    existing_cookie_keys = {
        (c.host.lstrip(".").lower(), c.name) for c in cookies_out
    }

    total_parsed = 0
    with tempfile.TemporaryDirectory(prefix="wtf_hindsight_") as htmp:
        for pdir in sorted(profile_dirs):
            if not pdir.is_dir():
                continue
            try:
                session = AnalysisSession(input_path=str(pdir), no_copy=False, temp_dir=htmp)
                found_profiles = session.find_browser_profiles(str(pdir))
                if not found_profiles:
                    continue
                if not session.run():
                    continue

                items = session.parsed_artifacts or []
                total_parsed += len(items)
                logs.append(f"pyhindsight procesó {len(items)} artefacto(s) en {pdir.name}.")
                for item in items:
                    itype = getattr(item, "row_type", "") or getattr(item, "interpretation", "")
                    cls_name = type(item).__name__
                    ts = getattr(item, "timestamp", None)
                    ep_us = dt_to_epoch_us(ts) if hasattr(ts, "year") else 0

                    if cls_name == "URLItem" or "url" in str(itype).lower():
                        url = str(getattr(item, "url", "") or "")
                        if not url:
                            continue
                        key = (url, ep_us // 1_000_000)
                        if key not in existing_visit_keys:
                            existing_visit_keys.add(key)
                            visits_out.append(
                                BrowserVisit(
                                    timestamp_utc=format_utc(ep_us),
                                    epoch_us=ep_us,
                                    browser=str(getattr(item, "browser_name", "Chromium (Hindsight)")),
                                    profile=Path(str(getattr(item, "profile", pdir.name))).name,
                                    user_account="Hindsight",
                                    url=url,
                                    domain=extract_domain(url),
                                    title=str(getattr(item, "name", "") or getattr(item, "title", "") or "(Sin título)"),
                                    visit_count=int(getattr(item, "visit_count", 1) or 1),
                                    typed_count=int(getattr(item, "typed_count", 0) or 0),
                                    transition_type=str(getattr(item, "transition_friendly", "link") or "link"),
                                    source_engine="pyhindsight",
                                )
                            )
                        if found := extract_search_from_url(url):
                            eng, qtxt = found
                            skey = (qtxt.lower(), ep_us // 1_000_000)
                            if skey not in seen_searches:
                                seen_searches.add(skey)
                                searches_out.append(
                                    SearchQuery(
                                        timestamp_utc=format_utc(ep_us),
                                        epoch_us=ep_us,
                                        browser="Chromium (Hindsight)",
                                        profile=pdir.name,
                                        engine=eng,
                                        query=qtxt,
                                        url=url,
                                    )
                                )
                    elif cls_name == "DownloadItem" or "download" in str(itype).lower():
                        url = str(getattr(item, "url", "") or "")
                        tpath = str(getattr(item, "target_path", "") or getattr(item, "full_path", "") or "")
                        fname = Path(tpath.replace("\\", "/")).name or "descarga"
                        dkey = (fname.lower(), url)
                        if dkey not in existing_dl_keys:
                            existing_dl_keys.add(dkey)
                            downloads_out.append(
                                DownloadRecord(
                                    timestamp_utc=format_utc(ep_us),
                                    epoch_us=ep_us,
                                    browser="Chromium (Hindsight)",
                                    profile=pdir.name,
                                    file_name=fname,
                                    target_path=tpath,
                                    url=url,
                                    domain=extract_domain(url),
                                    total_bytes=int(getattr(item, "total_bytes", 0) or 0),
                                    received_bytes=int(getattr(item, "received_bytes", 0) or 0),
                                    state=str(getattr(item, "state_friendly", "Complete") or "Complete"),
                                    danger_level=str(getattr(item, "danger_type_friendly", "Safe") or "Safe"),
                                )
                            )
                    elif cls_name == "CookieItem" or "cookie" in str(itype).lower():
                        host = str(getattr(item, "host_key", "") or getattr(item, "url", "") or "").lstrip(".").lower()
                        name = str(getattr(item, "name", "") or "")
                        if host and name:
                            ckey = (host, name)
                            if ckey not in existing_cookie_keys:
                                existing_cookie_keys.add(ckey)
                                cookies_out.append(
                                    CookieRecord(
                                        creation_utc=format_utc(ep_us),
                                        last_access_utc=format_utc(ep_us),
                                        expires_utc="-",
                                        browser="Chromium (Hindsight)",
                                        profile=pdir.name,
                                        host=host,
                                        name=name,
                                        path=str(getattr(item, "path", "/") or "/"),
                                        is_secure=bool(getattr(item, "secure", False)),
                                        is_http_only=bool(getattr(item, "http_only", False)),
                                        category=_classify_cookie(name, host, bool(getattr(item, "http_only", False))),
                                    )
                                )
            except Exception as exc:
                logs.append(f"pyhindsight omitió {pdir.name}: {exc}")

    return True, total_parsed, logs


def parse_extracted_artifacts(
    artifacts: list[ExtractedArtifact],
) -> tuple[list[BrowserVisit], list[SearchQuery], list[DownloadRecord], list[CookieRecord], list[str]]:
    """Ejecuta el análisis forense combinado (SQLite multi-navegador + pyhindsight)."""
    visits: list[BrowserVisit] = []
    searches: list[SearchQuery] = []
    downloads: list[DownloadRecord] = []
    cookies: list[CookieRecord] = []
    seen_searches: set[tuple[str, int]] = set()
    logs: list[str] = []

    profile_dirs: set[Path] = set()
    for art in artifacts:
        wpath = Path(art.working_path)
        profile_dirs.add(wpath.parent)
        name_low = wpath.name.lower()
        try:
            if name_low == "history":
                _parse_chromium_history(art, visits, searches, downloads, seen_searches)
            elif name_low == "cookies":
                _parse_chromium_cookies(art, cookies)
            elif name_low == "places.sqlite":
                _parse_firefox_places(art, visits, searches, downloads, seen_searches)
            elif name_low == "cookies.sqlite":
                _parse_firefox_cookies(art, cookies)
        except sqlite3.Error as exc:
            logs.append(f"Error leyendo SQLite {wpath.name} ({art.browser}): {exc}")

    ok_hs, hs_count, hs_logs = _run_pyhindsight_enrichment(
        profile_dirs, visits, downloads, cookies, searches, seen_searches
    )
    logs.extend(hs_logs)
    if ok_hs and hs_count > 0:
        logs.append(f"Motor integrado pyhindsight completó enriquecimiento ({hs_count} ítems).")

    visits.sort(key=lambda v: v.epoch_us)
    searches.sort(key=lambda s: s.epoch_us)
    downloads.sort(key=lambda d: d.epoch_us)
    return visits, searches, downloads, cookies, logs

#!/usr/bin/env python3
"""Genera evidencia forense sintética realista (Chrome, Edge, Firefox e imagen .img FAT32)."""

from __future__ import annotations

import json
import shutil
import sqlite3
import struct
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILES_ROOT = ROOT / "sample_evidence" / "workstation_profiles"
IMAGES_ROOT = ROOT / "sample_evidence" / "disk_images"

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def to_webkit(dt: datetime) -> int:
    return int((dt - WEBKIT_EPOCH).total_seconds() * 1_000_000)


def to_prtime(dt: datetime) -> int:
    return int((dt - UNIX_EPOCH).total_seconds() * 1_000_000)


def to_unix_s(dt: datetime) -> int:
    return int((dt - UNIX_EPOCH).total_seconds())


def create_chromium_history(
    db_path: Path,
    visits_data: list[tuple[str, str, datetime, int, int, int]],
    searches_terms: list[tuple[str, str, datetime]],
    downloads_data: list[tuple[str, str, str, datetime, int, int, int]],
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
        INSERT INTO meta VALUES ('version', '59');
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0 NOT NULL,
            typed_count INTEGER DEFAULT 0 NOT NULL,
            last_visit_time INTEGER NOT NULL,
            hidden INTEGER DEFAULT 0 NOT NULL,
            favicon_id INTEGER DEFAULT 0 NOT NULL
        );
        CREATE TABLE visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url INTEGER NOT NULL,
            visit_time INTEGER NOT NULL,
            from_visit INTEGER,
            transition INTEGER DEFAULT 0 NOT NULL,
            segment_id INTEGER,
            visit_duration INTEGER DEFAULT 0 NOT NULL,
            originator_cache_guid TEXT,
            originator_visit_id INTEGER
        );
        CREATE TABLE visit_source (
            id INTEGER PRIMARY KEY,
            source INTEGER NOT NULL
        );
        CREATE TABLE keyword_search_terms (
            keyword_id INTEGER NOT NULL,
            url_id INTEGER NOT NULL,
            term LONGVARCHAR NOT NULL,
            normalized_term LONGVARCHAR NOT NULL
        );
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY,
            guid VARCHAR NOT NULL,
            current_path LONGVARCHAR NOT NULL,
            target_path LONGVARCHAR NOT NULL,
            start_time INTEGER NOT NULL,
            received_bytes INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            state INTEGER NOT NULL,
            danger_type INTEGER NOT NULL,
            interrupt_reason INTEGER NOT NULL,
            hash BLOB NOT NULL,
            end_time INTEGER NOT NULL,
            opened INTEGER NOT NULL,
            last_access_time INTEGER NOT NULL,
            transient INTEGER NOT NULL,
            referrer VARCHAR NOT NULL,
            site_url VARCHAR NOT NULL,
            tab_url VARCHAR NOT NULL,
            tab_referrer_url VARCHAR NOT NULL,
            http_method VARCHAR NOT NULL,
            by_ext_id VARCHAR NOT NULL,
            by_ext_name VARCHAR NOT NULL,
            by_web_app_id VARCHAR NOT NULL,
            etag VARCHAR NOT NULL,
            last_modified VARCHAR NOT NULL,
            mime_type VARCHAR NOT NULL,
            original_mime_type VARCHAR NOT NULL
        );
        CREATE TABLE downloads_url_chains (
            id INTEGER NOT NULL,
            chain_index INTEGER NOT NULL,
            url LONGVARCHAR NOT NULL,
            PRIMARY KEY (id, chain_index)
        );
        """
    )

    url_ids: dict[str, int] = {}
    for url, title, dt, vcount, tcount, trans in visits_data:
        wk = to_webkit(dt)
        if url not in url_ids:
            cur.execute(
                "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time) VALUES (?, ?, ?, ?, ?)",
                (url, title, vcount, tcount, wk),
            )
            url_ids[url] = cur.lastrowid
        uid = url_ids[url]
        cur.execute(
            "INSERT INTO visits (url, visit_time, from_visit, transition, visit_duration) VALUES (?, ?, 0, ?, 45000000)",
            (uid, wk, trans),
        )

    for idx, (term, url, dt) in enumerate(searches_terms, start=1):
        wk = to_webkit(dt)
        if url not in url_ids:
            cur.execute(
                "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time) VALUES (?, ?, 1, 1, ?)",
                (url, f"{term} - Buscar", wk),
            )
            url_ids[url] = cur.lastrowid
        uid = url_ids[url]
        cur.execute(
            "INSERT INTO keyword_search_terms (keyword_id, url_id, term, normalized_term) VALUES (?, ?, ?, ?)",
            (idx, uid, term, term.lower()),
        )

    for did, (target, url, mime, dt, total_b, state, danger) in enumerate(downloads_data, start=1):
        wk = to_webkit(dt)
        cur.execute(
            """
            INSERT INTO downloads VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, X'', ?, 1, ?, 0, ?, ?, ?, ?, 'GET', '', '', '', '', '', ?, ?
            )
            """,
            (
                did,
                f"guid-dl-{did:04d}",
                target,
                target,
                wk,
                total_b,
                total_b,
                state,
                danger,
                wk + 5_000_000,
                wk + 5_000_000,
                url,
                url,
                url,
                url,
                mime,
                mime,
            ),
        )
        cur.execute("INSERT INTO downloads_url_chains VALUES (?, 0, ?)", (did, url))

    conn.commit()
    conn.close()


def create_chromium_cookies(
    db_path: Path,
    cookies_data: list[tuple[str, str, str, datetime, int, int]],
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
        INSERT INTO meta VALUES ('version', '21');
        CREATE TABLE cookies (
            creation_utc INTEGER NOT NULL,
            host_key TEXT NOT NULL,
            top_frame_site_key TEXT NOT NULL,
            name TEXT NOT NULL,
            value TEXT NOT NULL,
            encrypted_value BLOB NOT NULL,
            path TEXT NOT NULL,
            expires_utc INTEGER NOT NULL,
            is_secure INTEGER NOT NULL,
            is_httponly INTEGER NOT NULL,
            last_access_utc INTEGER NOT NULL,
            has_expires INTEGER NOT NULL,
            is_persistent INTEGER NOT NULL,
            priority INTEGER NOT NULL,
            samesite INTEGER NOT NULL,
            source_scheme INTEGER NOT NULL,
            source_port INTEGER NOT NULL,
            last_update_utc INTEGER NOT NULL
        );
        """
    )
    for host, name, val, dt, sec, http_only in cookies_data:
        wk = to_webkit(dt)
        exp = to_webkit(dt + timedelta(days=90))
        cur.execute(
            """
            INSERT INTO cookies VALUES (
                ?, ?, '', ?, ?, X'', '/', ?, ?, ?, ?, 1, 1, 1, 1, 2, 443, ?
            )
            """,
            (wk, host, name, val, exp, sec, http_only, wk + 3_600_000_000, wk),
        )
    conn.commit()
    conn.close()


def create_firefox_profile(
    profile_dir: Path,
    base_dt: datetime,
) -> None:
    profile_dir.mkdir(parents=True, exist_ok=True)
    places_db = profile_dir / "places.sqlite"
    cookies_db = profile_dir / "cookies.sqlite"
    for p in (places_db, cookies_db):
        if p.exists():
            p.unlink()

    conn = sqlite3.connect(places_db)
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE moz_places (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url LONGVARCHAR,
            title LONGVARCHAR,
            rev_host LONGVARCHAR,
            visit_count INTEGER DEFAULT 0,
            hidden INTEGER DEFAULT 0 NOT NULL,
            typed INTEGER DEFAULT 0 NOT NULL,
            frecency INTEGER DEFAULT -1 NOT NULL,
            last_visit_date INTEGER,
            description LONGVARCHAR
        );
        CREATE TABLE moz_bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type INTEGER,
            fk INTEGER,
            parent INTEGER,
            title LONGVARCHAR,
            dateAdded INTEGER,
            lastModified INTEGER,
            guid TEXT
        );
        CREATE TABLE moz_historyvisits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_visit INTEGER,
            place_id INTEGER,
            visit_date INTEGER,
            visit_type INTEGER,
            session INTEGER
        );
        CREATE TABLE moz_inputhistory (
            place_id INTEGER NOT NULL,
            input LONGVARCHAR NOT NULL,
            use_count INTEGER,
            PRIMARY KEY (place_id, input)
        );
        CREATE TABLE moz_anno_attributes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(32) UNIQUE NOT NULL
        );
        CREATE TABLE moz_annos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            place_id INTEGER NOT NULL,
            anno_attribute_id INTEGER,
            content LONGVARCHAR,
            flags INTEGER DEFAULT 0,
            expiration INTEGER DEFAULT 0,
            type INTEGER DEFAULT 1,
            dateAdded INTEGER DEFAULT 0,
            lastModified INTEGER DEFAULT 0
        );
        """
    )

    ff_visits = [
        (
            "https://duckduckgo.com/?q=limpiar+logs+eventos+windows+evtx",
            "limpiar logs eventos windows evtx en DuckDuckGo",
            base_dt + timedelta(days=1, hours=2, minutes=18),
            1,
        ),
        (
            "https://pastebin.com/raw/x9KzQ2mP",
            "Pastebin - Payload Raw Script",
            base_dt + timedelta(days=1, hours=2, minutes=25),
            2,
        ),
        (
            "https://docs.python.org/3/library/sqlite3.html",
            "sqlite3 — DB-API 2.0 interface for SQLite databases",
            base_dt + timedelta(days=1, hours=14, minutes=10),
            1,
        ),
        (
            "http://192.168.10.50:8080/panel",
            "Panel Interno Administración",
            base_dt + timedelta(days=2, hours=3, minutes=5),
            2,
        ),
        (
            "https://github.com/pypa/pip",
            "GitHub - pypa/pip",
            base_dt + timedelta(days=2, hours=15, minutes=40),
            1,
        ),
    ]
    for idx, (url, title, dt, vtype) in enumerate(ff_visits, start=1):
        pr = to_prtime(dt)
        cur.execute(
            "INSERT INTO moz_places (url, title, visit_count, typed, last_visit_date) VALUES (?, ?, 1, 1, ?)",
            (url, title, pr),
        )
        pid = cur.lastrowid
        cur.execute(
            "INSERT INTO moz_historyvisits (from_visit, place_id, visit_date, visit_type, session) VALUES (0, ?, ?, ?, 1)",
            (pid, pr, vtype),
        )
        if idx == 1:
            cur.execute("INSERT INTO moz_inputhistory VALUES (?, 'limpiar logs', 1)", (pid,))

    # Descarga anotada en Firefox
    dl_dt = base_dt + timedelta(days=1, hours=2, minutes=30)
    cur.execute(
        "INSERT INTO moz_places (url, title, visit_count, typed, last_visit_date) VALUES (?, ?, 1, 0, ?)",
        ("https://pastebin.com/dl/exfil_script.ps1", "exfil_script.ps1", to_prtime(dl_dt)),
    )
    dl_pid = cur.lastrowid
    cur.execute("INSERT INTO moz_anno_attributes (name) VALUES ('downloads/destinationFileURI')")
    attr_id = cur.lastrowid
    cur.execute(
        "INSERT INTO moz_annos (place_id, anno_attribute_id, content, dateAdded, lastModified) VALUES (?, ?, ?, ?, ?)",
        (
            dl_pid,
            attr_id,
            "file:///C:/Users/carlos.mendoza/Downloads/exfil_script.ps1",
            to_prtime(dl_dt),
            to_prtime(dl_dt),
        ),
    )
    conn.commit()
    conn.close()

    cconn = sqlite3.connect(cookies_db)
    ccur = cconn.cursor()
    ccur.executescript(
        """
        CREATE TABLE moz_cookies (
            id INTEGER PRIMARY KEY,
            name TEXT,
            value TEXT,
            host TEXT,
            path TEXT,
            expiry INTEGER,
            lastAccessed INTEGER,
            creationTime INTEGER,
            isSecure INTEGER,
            isHttpOnly INTEGER,
            sameSite INTEGER DEFAULT 0
        );
        """
    )
    # Cookie huérfana de servicio efímero (sin visita en places.sqlite -> evidencia anti-forense!)
    c_dt = base_dt + timedelta(days=2, hours=3, minutes=45)
    ccur.execute(
        "INSERT INTO moz_cookies (name, value, host, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly) VALUES (?, ?, ?, '/', ?, ?, ?, 1, 1)",
        (
            "PROTON_AUTH_SESSION",
            "sess_redacted_991a",
            ".proton.me",
            to_unix_s(c_dt + timedelta(days=30)),
            to_prtime(c_dt),
            to_prtime(c_dt),
        ),
    )
    cconn.commit()
    cconn.close()


def generate_all() -> tuple[Path, Path]:
    if PROFILES_ROOT.exists():
        shutil.rmtree(PROFILES_ROOT)
    IMAGES_ROOT.mkdir(parents=True, exist_ok=True)

    base_dt = datetime(2026, 11, 28, 8, 0, 0, tzinfo=timezone.utc)

    # 1. Google Chrome Profile
    chrome_dir = (
        PROFILES_ROOT
        / "Users"
        / "carlos.mendoza"
        / "AppData"
        / "Local"
        / "Google"
        / "Chrome"
        / "User Data"
        / "Default"
    )
    chrome_visits = [
        ("https://ecampus.utp.ac.pa/", "eCampus UTP - Aula Virtual", base_dt + timedelta(hours=1), 4, 1, 2),
        ("https://github.com/explore", "Explore GitHub", base_dt + timedelta(hours=2), 3, 1, 0),
        ("https://stackoverflow.com/questions/42339876", "Python SQLite read only URI", base_dt + timedelta(hours=3), 2, 0, 0),
        ("https://www.google.com/search?q=como+borrar+historial+chrome+sin+dejar+rastro", "Google Search", base_dt + timedelta(days=1, hours=18, minutes=10), 1, 1, 1),
        ("https://www.youtube.com/results?search_query=forensic+browser+artifacts+hindsight", "YouTube Search", base_dt + timedelta(days=1, hours=19), 1, 0, 7),
        ("https://mega.nz/folder/exfil2026#K9pQx", "MEGA Cloud Storage", base_dt + timedelta(days=2, hours=-5, minutes=40), 2, 1, 1),  # 02:40 UTC madrugada
        ("https://raw.githubusercontent.com/ejemplo/tools/main/loader.ps1", "Raw GitHub", base_dt + timedelta(days=2, hours=-4, minutes=50), 1, 0, 0),  # 03:10 UTC
        ("https://es.wikipedia.org/wiki/Inform%C3%A1tica_forense", "Informática forense - Wikipedia", base_dt + timedelta(days=2, hours=10), 1, 0, 0),
    ]
    chrome_searches = [
        ("como borrar historial chrome sin dejar rastro", "https://www.google.com/search?q=como+borrar+historial+chrome+sin+dejar+rastro", base_dt + timedelta(days=1, hours=18, minutes=10)),
        ("exfiltrar archivos mega anonimo", "https://www.bing.com/search?q=exfiltrar+archivos+mega+anonimo", base_dt + timedelta(days=2, hours=-5, minutes=20)),
    ]
    chrome_downloads = [
        (
            r"C:\Users\carlos.mendoza\Downloads\reporte_financiero_q4.pdf",
            "https://ecampus.utp.ac.pa/mod/resource/reporte_financiero_q4.pdf",
            "application/pdf",
            base_dt + timedelta(hours=1, minutes=30),
            2_458_624,
            1,
            0,  # Safe
        ),
        (
            r"C:\Users\carlos.mendoza\Downloads\actualizador_critico.exe",
            "https://raw.githubusercontent.com/ejemplo/tools/main/actualizador_critico.exe",
            "application/x-msdownload",
            base_dt + timedelta(days=2, hours=-4, minutes=40),
            845_120,
            1,
            1,  # Dangerous File
        ),
    ]
    create_chromium_history(chrome_dir / "History", chrome_visits, chrome_searches, chrome_downloads)
    create_chromium_cookies(
        chrome_dir / "Cookies",
        [
            (".ecampus.utp.ac.pa", "MoodleSession", "abc9921xyz", base_dt + timedelta(hours=1), 1, 1),
            (".mega.nz", "sid", "mega_token_demo", base_dt + timedelta(days=2, hours=-5, minutes=40), 1, 1),
            # Cookie huérfana de servicio de exfiltración borrado del historial
            (".transfer.sh", "session_upload_id", "tr_998811", base_dt + timedelta(days=2, hours=-4, minutes=10), 1, 1),
            (".google.com", "_ga", "GA1.2.123456.789", base_dt, 0, 0),
        ],
    )
    (chrome_dir / "Preferences").write_text(
        json.dumps({"profile": {"name": "Carlos Mendoza"}, "browser": {"last_redirect_origin": ""}}),
        encoding="utf-8",
    )
    (chrome_dir.parent / "Local State").write_text(
        json.dumps({"os_crypt": {}, "profile": {"info_cache": {"Default": {"name": "Carlos"}}}}),
        encoding="utf-8",
    )

    # 2. Microsoft Edge Profile
    edge_dir = (
        PROFILES_ROOT
        / "Users"
        / "carlos.mendoza"
        / "AppData"
        / "Local"
        / "Microsoft"
        / "Edge"
        / "User Data"
        / "Default"
    )
    create_chromium_history(
        edge_dir / "History",
        [
            ("https://www.bing.com/search?q=herramienta+mimikatz+credenciales", "Bing Search", base_dt + timedelta(days=2, hours=1, minutes=15), 1, 1, 1),
            ("https://learn.microsoft.com/en-us/sysinternals/", "Sysinternals - Microsoft Learn", base_dt + timedelta(days=2, hours=9), 2, 0, 0),
        ],
        [
            ("herramienta mimikatz credenciales", "https://www.bing.com/search?q=herramienta+mimikatz+credenciales", base_dt + timedelta(days=2, hours=1, minutes=15)),
        ],
        [
            (
                r"C:\Users\carlos.mendoza\Downloads\SysinternalsSuite.zip",
                "https://download.sysinternals.com/files/SysinternalsSuite.zip",
                "application/zip",
                base_dt + timedelta(days=2, hours=9, minutes=5),
                48_120_000,
                1,
                0,
            ),
        ],
    )
    create_chromium_cookies(
        edge_dir / "Cookies",
        [(".microsoft.com", "MS_PREF", "es-pa", base_dt + timedelta(days=2, hours=9), 1, 0)],
    )
    (edge_dir / "Preferences").write_text(json.dumps({"profile": {"name": "Edge Trabajo"}}), encoding="utf-8")

    # 3. Mozilla Firefox Profile
    ff_dir = (
        PROFILES_ROOT
        / "Users"
        / "carlos.mendoza"
        / "AppData"
        / "Roaming"
        / "Mozilla"
        / "Firefox"
        / "Profiles"
        / "x9k2p1.default-release"
    )
    create_firefox_profile(ff_dir, base_dt)

    # Marcador de sistema operativo Windows para identificación TSK
    win_marker = PROFILES_ROOT / "Windows" / "System32" / "system_info.txt"
    win_marker.parent.mkdir(parents=True, exist_ok=True)
    win_marker.write_text("Synthetic Windows 11 Workstation Image for WebTraceForensics\n", encoding="utf-8")

    # 4. Construir imagen forense real particionada (MBR + Ext4) sin privilegios root (~5 MiB)
    img_path = IMAGES_ROOT / "caso_corporativo_004.img"
    if img_path.exists():
        img_path.unlink()

    if shutil.which("mkfs.ext4"):
        with tempfile.TemporaryDirectory(prefix="wtf_img_stage_") as st_tmp:
            tmp_root = Path(st_tmp)
            stage = tmp_root / "rootfs"
            # Estructura típica Linux/Workstation dentro de la partición Ext4
            linux_home = stage / "home" / "carlos.mendoza"
            shutil.copytree(chrome_dir, linux_home / ".config" / "google-chrome" / "Default")
            shutil.copy(chrome_dir.parent / "Local State", linux_home / ".config" / "google-chrome" / "Local State")
            shutil.copytree(edge_dir, linux_home / ".config" / "microsoft-edge" / "Default")
            shutil.copytree(ff_dir, linux_home / ".mozilla" / "firefox" / "x9k2p1.default-release")
            (stage / "etc").mkdir(parents=True, exist_ok=True)
            (stage / "etc" / "os-release").write_text('NAME="Linux Workstation"\nVERSION="2026"\n', encoding="utf-8")

            part_img = tmp_root / "part_ext4.img"
            subprocess.run(
                ["mkfs.ext4", "-q", "-L", "CASO_004", "-d", str(stage), str(part_img), "6M"],
                check=True,
                capture_output=True,
            )
            part_bytes = part_img.read_bytes()
            offset_sectors = 2048
            part_sectors = len(part_bytes) // 512

            # Construir MBR estándar de 512 bytes en el sector 0
            mbr = bytearray(offset_sectors * 512)
            # Entrada de partición 1 en byte 446: status=0x80, CHS, type=0x83 (Linux), LBA, sectores
            entry = struct.pack(
                "<B3sB3sII",
                0x80,
                b"\x01\x01\x00",
                0x83,
                b"\xfe\xff\xff",
                offset_sectors,
                part_sectors,
            )
            mbr[446:462] = entry
            mbr[510:512] = b"\x55\xaa"

            with img_path.open("wb") as out_f:
                out_f.write(mbr)
                out_f.write(part_bytes)

    return PROFILES_ROOT, img_path


if __name__ == "__main__":
    p_dir, img_file = generate_all()
    print(f"Perfiles sintéticos generados en: {p_dir}")
    print(f"Imagen forense MBR+Ext4 generada en: {img_file} ({img_file.stat().st_size:,} bytes)")

"""Extractor forense de búsquedas realizadas a partir de URLs y parámetros de consulta."""

from __future__ import annotations

from urllib.parse import parse_qs, unquote_plus, urlparse

SEARCH_ENGINE_RULES: list[tuple[str, str, tuple[str, ...]]] = [
    ("google.", "Google", ("q",)),
    ("bing.com", "Bing", ("q",)),
    ("duckduckgo.com", "DuckDuckGo", ("q",)),
    ("search.yahoo.com", "Yahoo Search", ("p",)),
    ("youtube.com", "YouTube", ("search_query", "q")),
    ("github.com", "GitHub", ("q",)),
    ("search.brave.com", "Brave Search", ("q",)),
    ("yandex.", "Yandex", ("text",)),
    ("wikipedia.org", "Wikipedia", ("search",)),
    ("startpage.com", "Startpage", ("query", "q")),
    ("ecosia.org", "Ecosia", ("q",)),
    ("baidu.com", "Baidu", ("wd", "word")),
]


def extract_domain(url: str) -> str:
    """Extrae el hostname/dominio limpio de una URL."""
    if not url:
        return ""
    if url.startswith("file://"):
        return "local-file"
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def extract_search_from_url(url: str) -> tuple[str, str] | None:
    """Si la URL corresponde a un motor de búsqueda conocido, devuelve `(motor, consulta)`."""
    if not url:
        return None
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    params = parse_qs(parsed.query)

    for host_pat, engine_name, keys in SEARCH_ENGINE_RULES:
        if host_pat not in host:
            continue
        # Evitar falsos positivos en raíces sin ruta de búsqueda cuando aplica
        if host_pat == "github.com" and "/search" not in path:
            continue
        if host_pat == "youtube.com" and "/results" not in path:
            continue
        for key in keys:
            vals = params.get(key)
            if vals and vals[0].strip():
                query_text = unquote_plus(vals[0]).strip()
                if query_text:
                    return engine_name, query_text
    return None

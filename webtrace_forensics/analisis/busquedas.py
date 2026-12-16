from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

MOTORES = (
    ("google.", "Google", ("q",), ""),
    ("bing.com", "Bing", ("q",), "/search"),
    ("duckduckgo.com", "DuckDuckGo", ("q",), ""),
    ("search.yahoo.com", "Yahoo", ("p",), ""),
    ("youtube.com", "YouTube", ("search_query",), "/results"),
    ("github.com", "GitHub", ("q",), "/search"),
    ("search.brave.com", "Brave Search", ("q",), ""),
    ("yandex.", "Yandex", ("text",), ""),
    ("wikipedia.org", "Wikipedia", ("search",), ""),
    ("startpage.com", "Startpage", ("query", "q"), ""),
    ("ecosia.org", "Ecosia", ("q",), ""),
    ("baidu.com", "Baidu", ("wd", "word"), ""),
)


def dominio(url: str) -> str:
    if url.startswith("file://"):
        return "local-file"
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return host.removeprefix("www.")


def buscar(url: str) -> tuple[str, str] | None:
    try:
        partes = urlsplit(url)
        host = (partes.hostname or "").lower()
        parametros = parse_qs(partes.query)
    except ValueError:
        return None
    for patron, motor, claves, camino in MOTORES:
        if patron not in host or camino not in partes.path.lower():
            continue
        for clave in claves:
            valor = parametros.get(clave, [""])[0].strip()
            if valor:
                return motor, valor
    return None

from __future__ import annotations

import re
from pathlib import Path

DESCONOCIDO = "Chromium / Desconocido"
OBJETIVOS = {
    "history": "Historial",
    "cookies": "Cookies",
    "places.sqlite": "Historial (Firefox)",
    "cookies.sqlite": "Cookies (Firefox)",
    "web data": "Autocompletado",
    "formhistory.sqlite": "Autocompletado (Firefox)",
    "preferences": "Preferencias (extensiones)",
    "secure preferences": "Preferencias seguras (extensiones)",
    "extensions.json": "Extensiones (Firefox)",
    "history.db": "Historial (Safari)",
    "webcachev01.dat": "Historial (Internet Explorer)",
}
COOKIES_IE = "Cookies (Internet Explorer)"
ANEXOS = ("-wal", "-journal")
NAVEGADORES = (
    (
        "Microsoft Edge",
        {"edge", "edge beta", "edge dev", "edge sxs", "microsoft-edge", "microsoft edge", "com.microsoft.emmx"},
    ),
    ("Brave", {"brave", "brave-browser", "bravesoftware", "com.brave.browser"}),
    ("Opera", {"opera", "opera software", "opera stable", "opera gx stable", "com.opera.browser"}),
    ("Vivaldi", {"vivaldi"}),
    ("Safari", {"safari"}),
    ("Mozilla Firefox", {"firefox", "mozilla", ".mozilla", "org.mozilla.firefox"}),
    ("Google Chrome", {"chrome", "chrome beta", "google-chrome", "chromium", "com.android.chrome"}),
)
AJENOS = {"public", "default", "all users", "default user"}


def partes(ruta: str) -> list[str]:
    return [parte for parte in str(ruta).replace("\\", "/").split("/") if parte]


def cookie_ie(ruta: str) -> bool:
    segmentos = [parte.lower() for parte in partes(ruta)]
    carpeta = "/".join(segmentos[:-1])
    return bool(segmentos) and segmentos[-1].endswith(".txt") and "microsoft/windows/cookies" in carpeta


def tipo(ruta: str) -> str | None:
    if cookie_ie(ruta):
        return COOKIES_IE
    bajo = partes(ruta)[-1].lower()
    for anexo in ANEXOS:
        if bajo.endswith(anexo) and bajo[: -len(anexo)] in OBJETIVOS:
            return f"{OBJETIVOS[bajo[: -len(anexo)]]} ({anexo[1:].upper()})"
    return OBJETIVOS.get(bajo)


def navegador(ruta: str) -> str:
    segmentos = {p.lower() for p in partes(ruta)}
    if cookie_ie(ruta) or "webcachev01.dat" in segmentos:
        return "Internet Explorer"
    for nombre, claves in NAVEGADORES:
        if segmentos & claves:
            return nombre
    final = partes(ruta)[-1].lower() if partes(ruta) else ""
    return "Mozilla Firefox" if ".sqlite" in final else DESCONOCIDO


def perfil(ruta: str) -> str:
    segmentos = partes(ruta)
    for indice, segmento in enumerate(segmentos[:-1]):
        if segmento.lower() == "snapshots" and indice + 2 < len(segmentos):
            numero = segmentos[indice + 1]
            if re.fullmatch(r"\d+(\.\d+)+", numero):
                return f"{perfil('/'.join(segmentos[indice + 2:]))} (Snapshot {numero})"
        if re.fullmatch(r"default|profile \d+|guest profile", segmento, re.IGNORECASE):
            return segmento
        if segmento.lower() == "profiles" and indice + 2 < len(segmentos):
            return segmentos[indice + 1]
    if len(segmentos) > 1 and ".sqlite" in segmentos[-1].lower():
        return segmentos[-2]
    return "Default"


def usuario(ruta: str) -> str:
    segmentos = partes(ruta)
    if len(segmentos) > 2 and segmentos[0].lower() in ("users", "home") and segmentos[1].lower() not in AJENOS:
        return segmentos[1]
    return ""


def sistema(lista: list[str]) -> str:
    texto = "\n".join("/" + "/".join(partes(r)) + "/" for r in lista).lower()
    if "/data/com.android." in texto:
        return "Android"
    if "/library/application support/" in texto:
        return "macOS"
    if "/appdata/" in texto or "/windows/system32/" in texto:
        return "Windows"
    if any(marca in texto for marca in ("/.config/", "/.mozilla/", "/etc/os-release/", "/etc/passwd/")):
        return "Linux"
    if "/users/" in texto:
        return "Windows"
    return "Linux" if "/home/" in texto else "No determinado"


def segura(relativa: str) -> Path:
    limpias = []
    for parte in partes(relativa):
        parte = re.sub(r'[<>:"|?*\x00-\x1f]', "_", parte).rstrip(". ")
        if not parte:
            continue
        if re.fullmatch(r"(con|prn|aux|nul|com\d|lpt\d)(\..*)?", parte, re.IGNORECASE):
            parte = f"_{parte}"
        limpias.append(parte)
    return Path(*limpias) if limpias else Path("_")

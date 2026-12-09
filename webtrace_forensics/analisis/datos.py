from __future__ import annotations

from dataclasses import dataclass, field

from webtrace_forensics.analisis import busquedas, fechas
from webtrace_forensics.modelos import Artefacto, Busqueda, Cookie, Descarga, Visita

SESION = ("sess", "sid", "auth", "token", "jwt", "login", "csrf", "xsrf")
RASTREO = ("_ga", "_gid", "_gcl", "_fbp", "__utm", "_uet")
PUBLICIDAD = ("doubleclick", "analytics", "adservice", "adsystem", "adnxs", "facebook")


def clasificar(nombre: str, host: str) -> str:
    bajo = nombre.lower()
    if bajo.startswith(RASTREO) or bajo in ("id", "uid", "ide") or any(p in host for p in PUBLICIDAD):
        return "Rastreo / Analítica"
    if any(clave in bajo for clave in SESION):
        return "Autenticación / Sesión"
    return "Preferencias / Técnica"


@dataclass
class Datos:
    zona: str = "UTC"
    visitas: list[Visita] = field(default_factory=list)
    busquedas: list[Busqueda] = field(default_factory=list)
    descargas: list[Descarga] = field(default_factory=list)
    cookies: list[Cookie] = field(default_factory=list)
    bitacora: list[str] = field(default_factory=list)
    claves: set[tuple] = field(default_factory=set)
    buscadas: set[tuple[str, str]] = field(default_factory=set)
    hindsight: bool = False

    def visita(
        self,
        art: Artefacto,
        us: int,
        url: str,
        titulo: str,
        veces: int = 1,
        escritas: int = 0,
        transicion: str = "link",
        fuente: str = "SQLite",
    ) -> None:
        self.visitas.append(
            Visita(
                fechas.texto(us, self.zona), us, art.navegador, art.perfil, art.usuario, url,
                busquedas.dominio(url), titulo or "(Sin título)", veces, escritas, transicion, fuente,
            )
        )
        if hallada := busquedas.buscar(url):
            self.busqueda(art, us, hallada[0], hallada[1], url)

    def busqueda(self, art: Artefacto, us: int, motor: str, consulta: str, url: str) -> None:
        clave = (art.navegador, art.usuario, art.perfil, consulta.lower(), us // 1_000_000)
        self.buscadas.add((art.navegador, art.usuario, art.perfil, url))
        if clave in self.claves:
            return
        self.claves.add(clave)
        self.busquedas.append(
            Busqueda(fechas.texto(us, self.zona), us, art.navegador, art.perfil, motor, consulta, url, art.usuario)
        )

    def vista(self, art: Artefacto, url: str) -> bool:
        return (art.navegador, art.usuario, art.perfil, url) in self.buscadas

    def descarga(
        self,
        art: Artefacto,
        us: int,
        destino: str,
        url: str,
        tamano: int = 0,
        estado: str = "Completa",
        aviso: str = "Sin aviso",
        pagina: str = "",
    ) -> None:
        archivo = destino.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or "desconocido"
        self.descargas.append(
            Descarga(
                fechas.texto(us, self.zona), us, art.navegador, art.perfil, archivo, destino, url,
                busquedas.dominio(pagina) or busquedas.dominio(url), tamano, estado, aviso, art.usuario,
            )
        )

    def cookie(
        self,
        art: Artefacto,
        creada: int,
        acceso: int,
        expira: int,
        host: str,
        nombre: str,
        ruta: str,
        segura: bool,
        httponly: bool,
    ) -> None:
        host = host.lstrip(".").lower()
        self.cookies.append(
            Cookie(
                *(fechas.texto(us, self.zona) for us in (creada, acceso, expira)), art.navegador,
                art.perfil, host, nombre, ruta or "/", segura, httponly, clasificar(nombre, host), art.usuario,
            )
        )

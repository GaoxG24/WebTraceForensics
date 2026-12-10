from __future__ import annotations

from dataclasses import dataclass, field

from webtrace_forensics.analisis import busquedas, fechas
from webtrace_forensics.modelos import (
    BORRADO,
    PRESENTE,
    Artefacto,
    Autocompletado,
    Busqueda,
    Cookie,
    Descarga,
    Extension,
    Visita,
)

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


def condicion(art: Artefacto) -> str:
    return BORRADO if art.tipo.endswith("[eliminado]") else PRESENTE


@dataclass
class Datos:
    zona: str = "UTC"
    visitas: list[Visita] = field(default_factory=list)
    busquedas: list[Busqueda] = field(default_factory=list)
    descargas: list[Descarga] = field(default_factory=list)
    cookies: list[Cookie] = field(default_factory=list)
    autocompletado: list[Autocompletado] = field(default_factory=list)
    extensiones: list[Extension] = field(default_factory=list)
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
        estado: str = "",
    ) -> None:
        self.visitas.append(
            Visita(
                fechas.texto(us, self.zona), us, art.navegador, art.perfil, art.usuario, url,
                busquedas.dominio(url), titulo or "(Sin título)", veces, escritas, transicion, fuente,
                estado or condicion(art),
            )
        )
        if hallada := busquedas.buscar(url):
            self.busqueda(art, us, hallada[0], hallada[1], url, estado)

    def busqueda(
        self, art: Artefacto, us: int, motor: str, consulta: str, url: str, estado: str = ""
    ) -> None:
        clave = (art.navegador, art.usuario, art.perfil, consulta.lower(), us // 1_000_000)
        self.buscadas.add((art.navegador, art.usuario, art.perfil, url))
        if clave in self.claves:
            return
        self.claves.add(clave)
        self.busquedas.append(
            Busqueda(
                fechas.texto(us, self.zona), us, art.navegador, art.perfil, motor, consulta, url, art.usuario,
                estado or condicion(art),
            )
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
                condicion=condicion(art),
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
        valor: str = "",
        almacenamiento: str = "Texto",
    ) -> None:
        host = host.lstrip(".").lower()
        self.cookies.append(
            Cookie(
                *(fechas.texto(us, self.zona) for us in (creada, acceso, expira)), art.navegador,
                art.perfil, host, nombre, ruta or "/", segura, httponly, clasificar(nombre, host), art.usuario,
                valor, almacenamiento, condicion(art),
            )
        )

    def formulario(self, art: Artefacto, primera: int, ultima: int, campo: str, valor: str, veces: int) -> None:
        self.autocompletado.append(
            Autocompletado(
                campo, valor, veces, fechas.texto(primera, self.zona), fechas.texto(ultima, self.zona),
                ultima or primera, art.navegador, art.perfil, art.usuario, condicion(art),
            )
        )

    def extension(
        self, art: Artefacto, nombre: str, ident: str, version: str, us: int, activa: str
    ) -> None:
        if any(
            (e.navegador, e.usuario, e.perfil, e.id, e.condicion)
            == (art.navegador, art.usuario, art.perfil, ident, condicion(art))
            for e in self.extensiones
        ):
            return
        self.extensiones.append(
            Extension(
                nombre, ident, version, fechas.texto(us, self.zona), us, activa, art.navegador, art.perfil,
                art.usuario, condicion(art),
            )
        )

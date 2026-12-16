from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

PRESENTE = "Presente"
BORRADO = "Archivo eliminado"
RECUPERADO = "Recuperado del espacio libre"
AUSENTE = "Archivo descargado ya no existe"


def ahora() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass
class Caso:
    numero: str = ""
    nombre: str = ""
    investigador: str = ""
    fecha: str = ""
    tipo: str = ""
    descripcion: str = ""
    observaciones: str = ""


@dataclass
class Hash:
    archivo: str
    ruta: str
    tamano: int
    md5: str
    sha1: str
    sha256: str
    rol: str
    estado: str = "Registrado"
    nota: str = ""
    momento: str = field(default_factory=ahora)
    declarado: str = ""
    coincidencia: str = ""


@dataclass
class Artefacto:
    navegador: str
    usuario: str
    perfil: str
    tipo: str
    origen: str
    copia: str
    inodo: str = ""
    tamano: int = 0
    particion: int = 0
    sha256: str = ""


@dataclass
class Evidencia:
    nombre: str
    ruta: str
    tamano: int = 0
    sistema: str = "No determinado"
    particiones: str = "No determinado"
    so: str = "No determinado"
    zona: str = "UTC"
    zona_texto: str = "UTC"
    zona_fuente: str = "No se encontró la configuración de zona horaria en la imagen; se usa UTC."
    usuarios: list[str] = field(default_factory=list)
    navegadores: list[str] = field(default_factory=list)
    detalle: str = ""
    artefactos: list[Artefacto] = field(default_factory=list)
    bitacora: list[str] = field(default_factory=list)
    archivos: set[str] = field(default_factory=set, repr=False)


@dataclass
class Visita:
    fecha: str
    us: int
    navegador: str
    perfil: str
    usuario: str
    url: str
    dominio: str
    titulo: str
    veces: int = 1
    escritas: int = 0
    transicion: str = "link"
    fuente: str = "SQLite"
    condicion: str = PRESENTE


@dataclass
class Busqueda:
    fecha: str
    us: int
    navegador: str
    perfil: str
    motor: str
    consulta: str
    url: str
    usuario: str = ""
    condicion: str = PRESENTE


@dataclass
class Descarga:
    fecha: str
    us: int
    navegador: str
    perfil: str
    archivo: str
    destino: str
    url: str
    dominio: str
    tamano: int = 0
    estado: str = "Completa"
    aviso: str = "Sin aviso"
    usuario: str = ""
    abierta: str = ""
    condicion: str = PRESENTE


@dataclass
class Cookie:
    creada: str
    acceso: str
    expira: str
    navegador: str
    perfil: str
    host: str
    nombre: str
    ruta: str
    segura: bool
    httponly: bool
    categoria: str
    usuario: str = ""
    valor: str = ""
    almacenamiento: str = "Texto"
    condicion: str = PRESENTE


@dataclass
class Autocompletado:
    campo: str
    valor: str
    veces: int
    primera: str
    ultima: str
    us: int
    navegador: str
    perfil: str
    usuario: str = ""
    condicion: str = PRESENTE


@dataclass
class Extension:
    nombre: str
    id: str
    version: str
    instalada: str
    us: int
    activa: str
    navegador: str
    perfil: str
    usuario: str = ""
    condicion: str = PRESENTE


@dataclass
class Evento:
    fecha: str
    us: int
    tipo: str
    navegador: str
    dominio: str
    resumen: str
    detalle: str
    motor: str = ""
    usuario: str = ""
    perfil: str = ""
    condicion: str = PRESENTE


@dataclass
class Sitio:
    dominio: str
    visitas: int
    urls: int
    busquedas: int
    descargas: int
    cookies: int
    primera: str
    ultima: str


@dataclass
class Resumen:
    visitas: int = 0
    urls: int = 0
    dominios: int = 0
    busquedas: int = 0
    descargas: int = 0
    cookies: int = 0
    primero: str = "N/D"
    ultimo: str = "N/D"
    pico: str = "N/D"
    sitios: list[Sitio] = field(default_factory=list)
    horas: dict[int, int] = field(default_factory=dict)
    dias: dict[str, dict[str, int]] = field(default_factory=dict)
    navegadores: dict[str, int] = field(default_factory=dict)


@dataclass
class Seccion:
    titulo: str
    lineas: list[tuple[str, ...]]
    numerada: bool = False


@dataclass
class Resultado:
    caso: Caso
    evidencia: Evidencia
    hashes: list[Hash] = field(default_factory=list)
    visitas: list[Visita] = field(default_factory=list)
    busquedas: list[Busqueda] = field(default_factory=list)
    descargas: list[Descarga] = field(default_factory=list)
    cookies: list[Cookie] = field(default_factory=list)
    autocompletado: list[Autocompletado] = field(default_factory=list)
    extensiones: list[Extension] = field(default_factory=list)
    auditoria: list[tuple[str, str]] = field(default_factory=list)
    cronologia: list[Evento] = field(default_factory=list)
    resumen: Resumen = field(default_factory=Resumen)
    herramientas: list[str] = field(default_factory=list)
    conclusiones: list[Seccion] = field(default_factory=list)
    filtro: str = ""
    graficos: dict[str, bytes] = field(default_factory=dict)

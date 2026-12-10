from __future__ import annotations

from dataclasses import dataclass, replace

from webtrace_forensics.analisis import busquedas, conclusiones, cronologia, fechas, relacion
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import Cookie, Resultado

TIPOS = ("Visitas", "Búsquedas", "Descargas", "Cookies", "Autocompletado", "Extensiones")


@dataclass
class Criterio:
    desde: str = ""
    hasta: str = ""
    horas: tuple[int, int] | None = None
    tipo: str = ""
    navegador: str = ""
    perfil: str = ""
    sitio: str = ""
    texto: str = ""

    def activo(self) -> bool:
        return self != Criterio()

    def describir(self) -> str:
        partes = (
            ("Desde", self.desde),
            ("Hasta", self.hasta),
            ("Horario", f"{self.horas[0]:02d}:00 - {self.horas[1]:02d}:59" if self.horas else ""),
            ("Tipo", self.tipo),
            ("Navegador", self.navegador),
            ("Perfil", self.perfil),
            ("Sitio", self.sitio),
            ("Texto", self.texto),
        )
        return "; ".join(f"{nombre}: {valor}" for nombre, valor in partes if valor)


def nombrar(registro) -> str:
    return " / ".join(parte for parte in (registro.usuario, registro.perfil) if parte)


def momento(cookie: Cookie) -> int:
    return fechas.leer(cookie.acceso) or fechas.leer(cookie.creada)


def total(res: Resultado) -> int:
    return sum(
        len(lista)
        for lista in (
            res.visitas, res.busquedas, res.descargas, res.cookies, res.autocompletado, res.extensiones
        )
    )


def aplicar(res: Resultado, criterio: Criterio) -> Resultado:
    if not criterio.activo():
        return res
    zona = res.evidencia.zona
    texto = criterio.texto.lower()

    def pasa(tipo: str, registro, us: int, sitio: bool, *campos: str) -> bool:
        if criterio.tipo and tipo != criterio.tipo:
            return False
        if criterio.navegador and registro.navegador != criterio.navegador:
            return False
        if criterio.perfil and nombrar(registro) != criterio.perfil:
            return False
        if criterio.sitio and not sitio:
            return False
        if texto and not any(texto in campo.lower() for campo in campos):
            return False
        if not (criterio.desde or criterio.hasta or criterio.horas):
            return True
        local = fechas.local(us, zona)
        if not local:
            return False
        dia = local.strftime("%Y-%m-%d")
        if (criterio.desde and dia < criterio.desde) or (criterio.hasta and dia > criterio.hasta):
            return False
        return not criterio.horas or criterio.horas[0] <= local.hour <= criterio.horas[1]

    datos = Datos(
        visitas=[
            v for v in res.visitas
            if pasa("Visitas", v, v.us, v.dominio == criterio.sitio, v.url, v.titulo, v.dominio)
        ],
        busquedas=[
            b for b in res.busquedas
            if pasa("Búsquedas", b, b.us, busquedas.dominio(b.url) == criterio.sitio, b.consulta, b.motor, b.url)
        ],
        descargas=[
            d for d in res.descargas
            if pasa(
                "Descargas", d, d.us, d.dominio == criterio.sitio,
                d.archivo, d.dominio, d.url, d.destino, d.aviso,
            )
        ],
        cookies=[
            c for c in res.cookies
            if pasa(
                "Cookies", c, momento(c), bool(criterio.sitio) and relacion.afin(c.host, criterio.sitio),
                c.host, c.nombre, c.categoria, c.valor,
            )
        ],
        autocompletado=[
            a for a in res.autocompletado
            if pasa("Autocompletado", a, a.us, False, a.campo, a.valor)
        ],
        extensiones=[
            e for e in res.extensiones
            if pasa("Extensiones", e, e.us, False, e.nombre, e.id)
        ],
    )
    eventos, resumen = cronologia.resumir(datos, zona)
    return replace(
        res,
        visitas=datos.visitas,
        busquedas=datos.busquedas,
        descargas=datos.descargas,
        cookies=datos.cookies,
        autocompletado=datos.autocompletado,
        extensiones=datos.extensiones,
        cronologia=eventos,
        resumen=resumen,
        conclusiones=conclusiones.concluir(datos, resumen, res.evidencia.zona_texto),
        filtro=criterio.describir(),
    )

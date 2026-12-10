from __future__ import annotations

from collections import Counter, defaultdict

from webtrace_forensics.analisis import busquedas, fechas, relacion
from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import PRESENTE, Evento, Resumen, Sitio


def marca(condicion: str) -> str:
    return "" if condicion == PRESENTE else f" [{condicion}]"


def resumir(datos: Datos, zona: str) -> tuple[list[Evento], Resumen]:
    eventos: list[Evento] = []
    horas: Counter[int] = Counter({h: 0 for h in range(24)})
    dias: dict[str, dict[str, int]] = defaultdict(lambda: {"visitas": 0, "busquedas": 0, "descargas": 0})

    def contar(us: int, clase: str) -> None:
        if momento := fechas.local(us, zona):
            horas[momento.hour] += 1
            dias[momento.strftime("%Y-%m-%d")][clase] += 1

    visitas: Counter[str] = Counter()
    urls: dict[str, set[str]] = defaultdict(set)
    momentos: dict[str, list[int]] = defaultdict(list)
    for v in datos.visitas:
        contar(v.us, "visitas")
        if v.dominio:
            visitas[v.dominio] += 1
            urls[v.dominio].add(v.url)
            if v.us:
                momentos[v.dominio].append(v.us)
        eventos.append(
            Evento(
                v.fecha, v.us, "Visita", v.navegador, v.dominio or "-", v.titulo, f"{v.url} [{v.transicion}]{marca(v.condicion)}",
                usuario=v.usuario, perfil=v.perfil, condicion=v.condicion,
            )
        )
    for b in datos.busquedas:
        contar(b.us, "busquedas")
        eventos.append(
            Evento(
                b.fecha, b.us, "Búsqueda", b.navegador, busquedas.dominio(b.url) or "-", f'"{b.consulta}"',
                b.url, b.motor, b.usuario, b.perfil, b.condicion,
            )
        )
    for d in datos.descargas:
        contar(d.us, "descargas")
        eventos.append(
            Evento(
                d.fecha, d.us, "Descarga", d.navegador, d.dominio or "-",
                f"{d.archivo} ({d.estado})", f"{d.url} -> {d.destino}{marca(d.condicion)}", usuario=d.usuario,
                perfil=d.perfil, condicion=d.condicion,
            )
        )
    eventos.sort(key=lambda e: e.us)

    bajadas = Counter(d.dominio for d in datos.descargas if d.dominio)
    consultas = Counter(busquedas.dominio(b.url) for b in datos.busquedas)
    cookies = relacion.contador(Counter(c.host.removeprefix("www.") for c in datos.cookies))
    sitios = [
        Sitio(
            nombre, visitas[nombre], len(urls.get(nombre, ())), consultas[nombre], bajadas[nombre],
            cookies(nombre),
            fechas.texto(min(momentos.get(nombre, ()), default=0), zona),
            fechas.texto(max(momentos.get(nombre, ()), default=0), zona),
        )
        for nombre in sorted(set(visitas) | set(bajadas), key=lambda n: (-visitas[n], -bajadas[n], n))
    ]

    validos = [e.us for e in eventos if e.us]
    hora, cuantos = max(horas.items(), key=lambda par: par[1])
    resumen = Resumen(
        visitas=len(datos.visitas),
        urls=len({v.url for v in datos.visitas}),
        dominios=len(visitas),
        busquedas=len(datos.busquedas),
        descargas=len(datos.descargas),
        cookies=len(datos.cookies),
        primero=fechas.texto(min(validos), zona) if validos else "N/D",
        ultimo=fechas.texto(max(validos), zona) if validos else "N/D",
        pico=f"{hora:02d}:00 - {hora:02d}:59 ({cuantos} eventos)" if cuantos else "N/D",
        sitios=sitios,
        horas=dict(sorted(horas.items())),
        dias=dict(sorted(dias.items())),
        navegadores=dict(Counter(v.navegador for v in datos.visitas)),
    )
    return eventos, resumen

from __future__ import annotations

from collections import Counter
from collections.abc import Callable

from webtrace_forensics.analisis import busquedas
from webtrace_forensics.modelos import Resultado

PAGINAS = 15


def sufijos(host: str) -> list[str]:
    partes = host.split(".")
    return [".".join(partes[i:]) for i in range(max(len(partes) - 1, 1))]


def afin(host: str, dominio: str) -> bool:
    host = host.removeprefix("www.")
    return dominio in sufijos(host) or host in sufijos(dominio)


def contador(hosts: Counter[str]) -> Callable[[str], int]:
    debajo: Counter[str] = Counter()
    for host, total in hosts.items():
        for sufijo in sufijos(host):
            debajo[sufijo] += total
    return lambda dominio: debajo[dominio] + sum(hosts[s] for s in sufijos(dominio)[1:])


def detalle(res: Resultado, dominio: str) -> list[list]:
    propias = [v for v in res.visitas if v.dominio == dominio]
    paginas = Counter(v.url for v in propias)
    ultimas = {v.url: v.fecha for v in sorted(propias, key=lambda v: v.us)}
    return [
        *(["Página visitada", n, ultimas[url], url] for url, n in paginas.most_common(PAGINAS)),
        *(["Descarga", "", d.fecha, f"{d.archivo} <- {d.url}"] for d in res.descargas if d.dominio == dominio),
        *(["Búsqueda", "", b.fecha, b.consulta] for b in res.busquedas if busquedas.dominio(b.url) == dominio),
        *(
            ["Cookie", "", c.acceso, f"{c.nombre} ({c.host}, {c.categoria})"]
            for c in res.cookies if afin(c.host, dominio)
        ),
    ]

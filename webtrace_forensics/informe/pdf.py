from __future__ import annotations

from collections import Counter
from io import BytesIO
from pathlib import Path

from reportlab.lib.units import mm
from reportlab.platypus import Image, KeepTogether, NextPageTemplate, PageBreak, Spacer
from reportlab.platypus.tableofcontents import TableOfContents

from webtrace_forensics.informe import textos
from webtrace_forensics.informe.estilo import (
    ANCHO,
    APARTADO,
    CENTRO,
    GRUPO,
    LEYENDA,
    SECCION,
    TEXTO,
    TITULO,
    ficha,
    parrafo,
    tabla,
    titular,
    vinetas,
)
from webtrace_forensics.informe.plantilla import LOGO, PROGRAMA, Documento
from webtrace_forensics.modelos import Resultado

SITIOS = 25


def rotulo(res: Resultado) -> str:
    return f"{res.caso.numero} - {res.caso.nombre}"


def nota(total: int):
    return parrafo(f"Se muestran {min(total, textos.FILAS)} de {total} registros (los más recientes).")


def portada(res: Resultado) -> list:
    caso, huella = res.caso, res.hashes[0]
    return [
        Spacer(1, 24 * mm),
        Image(str(LOGO), width=34 * mm, height=34 * mm),
        Spacer(1, 6 * mm),
        parrafo(PROGRAMA, CENTRO),
        Spacer(1, 12 * mm),
        parrafo(rotulo(res), TITULO),
        Spacer(1, 14 * mm),
        ficha([
            ("Número de caso", caso.numero),
            ("Nombre del caso", caso.nombre),
            ("Investigador", caso.investigador),
            ("Fecha del análisis", caso.fecha),
            ("Evidencia", res.evidencia.nombre),
            ("SHA-256 de la evidencia", huella.sha256),
            ("Estado de integridad", huella.estado),
        ]),
        Spacer(1, 24 * mm),
        parrafo(
            "CONFIDENCIAL. Contiene información obtenida de evidencia digital; su distribución se limita a "
            "las partes autorizadas del caso.",
            CENTRO,
        ),
        NextPageTemplate("cuerpo"),
        PageBreak(),
    ]


def indice() -> list:
    contenido = TableOfContents(dotsMinLevel=0)
    contenido.levelStyles = [
        TEXTO.clone("nivel1", fontName="Times-Bold", leading=16),
        TEXTO.clone("nivel2", leftIndent=18, leading=13),
    ]
    return [parrafo("Índice", TITULO), contenido, PageBreak()]


def generales(res: Resultado) -> list:
    caso, ev = res.caso, res.evidencia
    return [
        parrafo("1. Información general del caso", SECCION),
        ficha([
            ("Número de caso", caso.numero), ("Nombre", caso.nombre), ("Investigador", caso.investigador),
            ("Fecha del análisis", caso.fecha), ("Tipo de evidencia", f"Imagen forense {caso.tipo}"),
            ("Descripción", caso.descripcion or "-"), ("Observaciones", caso.observaciones or "-"),
        ]),
        *titular("1.1 Objeto del análisis", APARTADO, 30),
        parrafo(textos.OBJETO),
        *titular("1.2 Alcance y limitaciones", APARTADO, 40),
        *vinetas((linea,) for linea in textos.ALCANCE),
        *titular("2. Información de la evidencia", espacio=75),
        ficha([
            ("Nombre", ev.nombre), ("Origen", ev.ruta), ("Tamaño", f"{ev.tamano:,} bytes"),
            ("Sistema de archivos", ev.sistema), ("Particiones", ev.particiones),
            ("Sistema operativo", ev.so), ("Zona horaria", ev.zona_texto),
            ("Origen de la zona horaria", ev.zona_fuente), ("Usuarios", ", ".join(ev.usuarios) or "N/D"),
            ("Navegadores", ", ".join(ev.navegadores) or "N/D"), ("Detalle", ev.detalle),
        ]),
        Spacer(1, 2 * mm),
        parrafo("Las fechas de la actividad web de este informe están expresadas en la zona horaria de la evidencia."),
    ]


def integridad(res: Resultado) -> list:
    original = res.hashes[0]
    cuerpo = [
        *titular("3. Validación de integridad", espacio=65),
        parrafo(f"Resultado de la verificación de la imagen original: {original.estado}. {original.nota.rstrip('.')}."),
        Spacer(1, 2 * mm),
    ]
    for huella in res.hashes:
        filas = [("MD5", huella.md5), ("SHA-1", huella.sha1), ("SHA-256", huella.sha256)]
        titulo = f"{huella.archivo} | {huella.rol}: {huella.estado}"
        cuerpo.append(KeepTogether([ficha(filas, True, titulo), Spacer(1, 3 * mm)]))
    return cuerpo


def metodo(res: Resultado) -> list:
    return [
        *titular("4. Metodología utilizada", espacio=70),
        tabla(["Fase", "Descripción"], [list(fase) for fase in textos.METODOLOGIA], [1, 4]),
        Spacer(1, 2 * mm),
        parrafo(textos.REFERENCIA),
        *titular("5. Herramientas empleadas", espacio=60),
        tabla(["Herramienta", "Versión", "Uso"], [list(h) for h in res.herramientas], [3, 2, 6]),
    ]


def resultados(res: Resultado) -> list:
    resumen = res.resumen
    return [
        *titular("6. Resultados del análisis", espacio=110),
        tabla(
            ["Visitas", "Sitios", "Búsquedas", "Descargas", "Cookies"],
            [[resumen.visitas, resumen.dominios, resumen.busquedas, resumen.descargas, resumen.cookies]],
            [1, 1, 1, 1, 1],
        ),
        Spacer(1, 2 * mm),
        ficha([("Período registrado", f"{resumen.primero} a {resumen.ultimo}"), ("Franja pico", resumen.pico)]),
        *titular("6.1 Búsquedas realizadas", APARTADO, 35),
        nota(len(res.busquedas)),
        tabla(
            ["Fecha", "Navegador", "Motor", "Consulta"],
            [[b.fecha, b.navegador, b.motor, b.consulta] for b in res.busquedas[-textos.FILAS:]],
            [3, 2, 2, 5],
        ),
        *titular("6.2 Descargas", APARTADO, 40),
        nota(len(res.descargas)),
        tabla(
            ["Fecha", "Archivo", "Sitio", "Estado", "Abierta", "Aviso", "Origen"],
            [
                [d.fecha, d.archivo, d.dominio, d.estado, d.abierta, d.aviso, d.url]
                for d in res.descargas[-textos.FILAS:]
            ],
            [4, 5, 6, 3, 3, 4, 7],
        ),
        *titular("6.3 Cookies por categoría", APARTADO, 35),
        tabla(["Categoría", "Cantidad"], [[k, v] for k, v in Counter(c.categoria for c in res.cookies).items()], [3, 1]),
    ]


def hallazgos(res: Resultado) -> list:
    advertidas = [d for d in res.descargas if d.aviso != "Sin aviso"]
    return [
        *titular("7. Hallazgos relevantes", espacio=100),
        *titular("7.1 Sitios más visitados y su relación con otros datos", APARTADO, 40),
        parrafo(f"Los {SITIOS} sitios con más visitas, con sus búsquedas, descargas y cookies."),
        tabla(
            ["Sitio", "Visitas", "Búsquedas", "Descargas", "Cookies", "Primera visita", "Última visita"],
            [
                [s.dominio, s.visitas, s.busquedas, s.descargas, s.cookies, s.primera, s.ultima]
                for s in res.resumen.sitios[:SITIOS]
            ],
            [8, 3, 4, 4, 3, 5, 5],
        ),
        *titular("7.2 Descargas marcadas por el navegador", APARTADO, 35),
        tabla(
            ["Fecha", "Archivo", "Sitio", "Aviso"],
            [[d.fecha, d.archivo, d.dominio, d.aviso] for d in advertidas],
            [3, 4, 4, 3],
        ),
    ]


def graficas(res: Resultado) -> list:
    cuerpo = [*titular("8. Evidencia gráfica", espacio=120)]
    if res.filtro:
        cuerpo.append(
            parrafo(
                f"Las gráficas de esta sección se generaron con un filtro ({res.filtro}). "
                "El resto del informe incluye todos los datos."
            )
        )
    for numero, (clave, imagen) in enumerate(res.graficos.items(), 1):
        cuerpo.append(
            KeepTogether([
                Image(BytesIO(imagen), width=ANCHO, height=82 * mm, kind="proportional"),
                parrafo(f"Figura {numero}. {textos.FIGURAS[clave]}.", LEYENDA),
            ])
        )
    return cuerpo


def conclusiones(res: Resultado) -> list:
    cuerpo = [*titular("9. Conclusiones técnicas", espacio=70)]
    for seccion in res.conclusiones:
        cuerpo += titular(seccion.titulo.upper(), GRUPO, 30)
        cuerpo += vinetas(seccion.lineas, seccion.numerada)
    return cuerpo


def anexos(res: Resultado) -> list:
    ev = res.evidencia
    return [
        *titular("10. Anexos", espacio=70),
        parrafo("10.1 Cronología de navegación", APARTADO),
        nota(len(res.cronologia)),
        tabla(
            ["Fecha", "Tipo", "Navegador", "Sitio", "Motor", "Resumen"],
            [
                [e.fecha, e.tipo, e.navegador, e.dominio, e.motor, e.resumen]
                for e in res.cronologia[-textos.FILAS:]
            ],
            [5, 3, 4, 6, 4, 8],
        ),
        *titular("10.2 Artefactos extraídos", APARTADO, 35),
        tabla(
            ["Navegador", "Usuario", "Artefacto", "Inodo", "Ruta en la imagen"],
            [[a.navegador, a.usuario, a.tipo, a.inodo, a.origen] for a in ev.artefactos],
            [6, 4, 6, 3, 13],
        ),
        *titular("10.3 Bitácora técnica", APARTADO, 35),
        parrafo(textos.BITACORA),
        *(vinetas((linea,) for linea in ev.bitacora) or [parrafo("Sin incidencias.")]),
    ]


def firma(res: Resultado) -> list:
    return [
        KeepTogether([
            Spacer(1, 24 * mm),
            parrafo("_______________________________", CENTRO),
            parrafo(res.caso.investigador, CENTRO),
            parrafo("Firma del investigador", CENTRO),
        ])
    ]


def historia(res: Resultado) -> list:
    return [
        *portada(res),
        *indice(),
        *generales(res),
        *integridad(res),
        *metodo(res),
        *resultados(res),
        *hallazgos(res),
        *graficas(res),
        *conclusiones(res),
        *anexos(res),
        *firma(res),
    ]


def exportar(res: Resultado, destino: Path | BytesIO) -> None:
    salida = destino if isinstance(destino, BytesIO) else str(destino)
    Documento(salida, rotulo(res), res.caso.investigador).multiBuild(historia(res))

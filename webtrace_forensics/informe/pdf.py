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
from webtrace_forensics.modelos import PRESENTE, Resultado
from webtrace_forensics.nucleo import rutas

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
        *(
            [parrafo("La imagen está en formato E01: las huellas corresponden al contenido del disco que almacena, no al archivo E01.")]
            if original.nota.startswith("Contenido") or original.ruta.lower().endswith(".e01")
            else []
        ),
        parrafo(
            f"Hash de adquisición registrado: {original.declarado}. {original.coincidencia}."
            if original.declarado
            else "No se indicó un hash de adquisición para compararlo con el de la imagen."
        ),
        Spacer(1, 2 * mm),
    ]
    for huella in res.hashes:
        if rutas.cookie_ie(huella.ruta):
            continue
        filas = [("MD5", huella.md5), ("SHA-1", huella.sha1), ("SHA-256", huella.sha256)]
        titulo = f"{huella.archivo} | {huella.rol}: {huella.estado}"
        cuerpo.append(KeepTogether([ficha(filas, True, titulo), Spacer(1, 3 * mm)]))
    if sueltas := [huella for huella in res.hashes if rutas.cookie_ie(huella.ruta)]:
        cuerpo += [
            *titular("Archivos de cookies de Internet Explorer", APARTADO, 35),
            tabla(
                ["Archivo", "MD5", "SHA-256"],
                [[h.archivo, h.md5, h.sha256] for h in sueltas],
                [4, 6, 11],
                (1, 2),
            ),
        ]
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
        *titular("6.4 Autocompletado de formularios", APARTADO, 35),
        nota(len(res.autocompletado)),
        tabla(
            ["Última vez", "Navegador", "Campo", "Valor", "Veces", "Condición"],
            [
                [a.ultima, a.navegador, a.campo, a.valor, a.veces, a.condicion]
                for a in res.autocompletado[-textos.FILAS:]
            ],
            [5, 4, 4, 6, 2, 4],
        ),
        *titular("6.5 Extensiones instaladas", APARTADO, 35),
        tabla(
            ["Nombre", "Versión", "Instalada", "Estado", "Navegador", "Condición"],
            [
                [e.nombre, e.version, e.instalada, e.activa, f"{e.navegador} ({e.usuario})", e.condicion]
                for e in res.extensiones
            ],
            [7, 2, 5, 3, 4, 4],
        ),
    ]


def eliminados(res: Resultado) -> list[list]:
    grupos = (
        ("Visita", res.visitas, lambda r: r.url),
        ("Búsqueda", res.busquedas, lambda r: r.consulta),
        ("Descarga", res.descargas, lambda r: f"{r.archivo} ({r.url})"),
    )
    return [
        [r.fecha, tipo, r.navegador, describir(r), r.condicion]
        for tipo, lista, describir in grupos
        for r in lista
        if r.condicion != PRESENTE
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
        *titular("7.3 Registros eliminados o recuperados", APARTADO, 35),
        parrafo(
            "Registros que provienen de archivos eliminados del sistema de archivos o que se recuperaron del "
            "espacio libre de las bases de datos, y descargas cuyo archivo ya no está en su carpeta. Un registro "
            "recuperado conserva solo parte de sus datos y su fecha debe contrastarse."
        ),
        tabla(
            ["Fecha", "Tipo", "Navegador", "Detalle", "Condición"],
            eliminados(res)[-textos.FILAS:],
            [4, 2, 3, 10, 4],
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
        *titular("10.2 Cookies con su valor almacenado", APARTADO, 35),
        parrafo(
            "Los valores se muestran tal como están en la base de datos. Los valores cifrados se muestran en "
            "hexadecimal y no se descifran."
        ),
        nota(len(res.cookies)),
        tabla(
            ["Host", "Nombre", "Valor", "Almacenamiento", "Navegador", "Condición"],
            [
                [c.host, c.nombre, c.valor, c.almacenamiento, c.navegador, c.condicion]
                for c in res.cookies[-textos.FILAS:]
            ],
            [5, 4, 9, 4, 3, 3],
            (2,),
        ),
        *titular("10.3 Artefactos extraídos", APARTADO, 35),
        tabla(
            ["Navegador", "Usuario", "Artefacto", "Inodo", "Ruta en la imagen"],
            [[a.navegador, a.usuario, a.tipo, a.inodo, a.origen] for a in ev.artefactos],
            [6, 4, 6, 3, 13],
        ),
        *titular("10.4 Bitácora técnica", APARTADO, 35),
        parrafo(textos.BITACORA),
        *(vinetas((linea,) for linea in ev.bitacora) or [parrafo("Sin incidencias.")]),
        *titular("10.5 Registro de auditoría", APARTADO, 35),
        parrafo(
            f"Acciones realizadas con la herramienta durante la sesión de análisis del investigador "
            f"{res.caso.investigador}. Las horas están en UTC."
        ),
        tabla(["Momento (UTC)", "Acción"], [list(entrada) for entrada in res.auditoria], [3, 10]),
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

from __future__ import annotations

from collections import Counter
from io import BytesIO

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator

from webtrace_forensics.analisis import fechas
from webtrace_forensics.modelos import Resultado

FONDO = "#FFFFFF"
TEXTO = "#1E293B"
LINEA = "#CBD5E1"
PALETA = ("#257DE0", "#F47230", "#00B894", "#F2A600", "#EE7FAC", "#008A17", "#6A4CE2", "#EC4647")
AZUL = PALETA[0]
SERIES = (("visitas", "Visitas", PALETA[0]), ("busquedas", "Búsquedas", PALETA[1]),
          ("descargas", "Descargas", PALETA[2]))
SEMANA = ("Lunes", "Martes", "Miércoles", "Jueves", "Viernes", "Sábado", "Domingo")
DIAS = 14


def lienzo(titulo: str, ancho: float = 6.4) -> tuple[Figure, object]:
    figura = Figure(figsize=(ancho, 3.8), facecolor=FONDO)
    ejes = figura.add_subplot(111)
    ejes.set_title(titulo, color=TEXTO, fontsize=11, fontweight="bold", pad=8)
    ejes.tick_params(colors=TEXTO, labelsize=8)
    for lado in ("top", "right"):
        ejes.spines[lado].set_visible(False)
    for lado in ("bottom", "left"):
        ejes.spines[lado].set_color(LINEA)
    return figura, ejes


def rotular(ejes, horizontal: str, vertical: str) -> None:
    ejes.set_xlabel(horizontal, color=TEXTO, fontsize=9)
    ejes.set_ylabel(vertical, color=TEXTO, fontsize=9)


def vacio(ejes) -> None:
    ejes.set_xticks([])
    ejes.set_yticks([])
    ejes.text(0.5, 0.5, "Sin datos", ha="center", va="center", color=TEXTO, transform=ejes.transAxes)


def ranking(titulo: str, conteo: list[tuple[str, int]], valor: str, nombre: str) -> Figure:
    figura, ejes = lienzo(titulo)
    if conteo:
        datos = list(reversed(conteo))
        posiciones = range(len(datos))
        barras = ejes.barh(posiciones, [total for _, total in datos], height=0.7, color=AZUL)
        ejes.set_yticks(posiciones)
        ejes.set_yticklabels([clave[:28] for clave, _ in datos])
        ejes.bar_label(barras, padding=3, color=TEXTO, fontsize=8)
        ejes.xaxis.set_major_locator(MaxNLocator(integer=True))
        ejes.margins(x=0.1)
        ejes.set_ylim(min(-0.6, len(datos) - 6.4), len(datos) - 0.4)
        rotular(ejes, valor, nombre)
    else:
        vacio(ejes)
    figura.tight_layout()
    return figura


def sitios(res: Resultado) -> Figure:
    conteo = [(s.dominio, s.visitas) for s in res.resumen.sitios if s.visitas][:10]
    return ranking("Top 10 de sitios más visitados", conteo, "Número de visitas", "Sitio")


def horas(res: Resultado) -> Figure:
    figura, ejes = lienzo("Actividad por hora del día")
    valores = [res.resumen.horas.get(h, 0) for h in range(24)]
    if any(valores):
        ejes.bar(range(24), valores, color=AZUL)
        ejes.set_xticks(range(0, 24, 2))
        ejes.set_xticklabels([f"{h:02d}:00" for h in range(0, 24, 2)], rotation=45, ha="right")
        ejes.yaxis.set_major_locator(MaxNLocator(integer=True))
        rotular(ejes, f"Hora del día ({res.evidencia.zona_texto})", "Cantidad de eventos")
    else:
        vacio(ejes)
    figura.tight_layout()
    return figura


def dias(res: Resultado) -> Figure:
    figura, ejes = lienzo(f"Actividad por día (últimos {DIAS} días con registros)", 11)
    claves = list(res.resumen.dias)[-DIAS:]
    if claves:
        ancho = 0.8 / len(SERIES)
        for indice, (clave, etiqueta, color) in enumerate(SERIES):
            valores = [res.resumen.dias[f][clave] for f in claves]
            posiciones = [x + (indice - 1) * ancho for x in range(len(claves))]
            barras = ejes.bar(
                posiciones, valores, ancho, label=etiqueta, color=color, edgecolor=FONDO, linewidth=1
            )
            ejes.bar_label(barras, labels=[v or "" for v in valores], color=TEXTO, fontsize=7.5)
        ejes.set_xticks(range(len(claves)))
        ejes.set_xticklabels(claves, rotation=30, ha="right")
        ejes.set_xlim(-0.8, max(len(claves), 7) - 0.2)
        ejes.yaxis.set_major_locator(MaxNLocator(integer=True))
        ejes.margins(y=0.2)
        ejes.legend(frameon=False, fontsize=8, labelcolor=TEXTO, ncols=len(SERIES))
        rotular(ejes, "Día", "Cantidad")
    else:
        vacio(ejes)
    figura.tight_layout()
    return figura


def semana(res: Resultado) -> Figure:
    figura, ejes = lienzo("Mapa de calor: día de la semana y hora", 11)
    matriz = [[0] * 24 for _ in SEMANA]
    for evento in res.cronologia:
        if local := fechas.local(evento.us, res.evidencia.zona):
            matriz[local.weekday()][local.hour] += 1
    maximo = max(max(fila) for fila in matriz)
    if maximo:
        mapa = ejes.imshow(matriz, cmap="Blues", aspect="auto", vmin=0, vmax=maximo)
        for fila, valores in enumerate(matriz):
            for hora, total in enumerate(valores):
                if total:
                    tinta = FONDO if total > maximo / 2 else TEXTO
                    ejes.text(hora, fila, total, ha="center", va="center", color=tinta, fontsize=7)
        ejes.set_xticks(range(24))
        ejes.set_xticklabels([f"{h:02d}" for h in range(24)])
        ejes.set_yticks(range(len(SEMANA)))
        ejes.set_yticklabels(SEMANA)
        barra = figura.colorbar(mapa, ax=ejes, pad=0.01, ticks=MaxNLocator(integer=True))
        barra.set_label("Cantidad de eventos", color=TEXTO, fontsize=8)
        barra.ax.tick_params(colors=TEXTO, labelsize=7)
        rotular(ejes, f"Hora del día ({res.evidencia.zona_texto})", "Día de la semana")
    else:
        vacio(ejes)
    figura.tight_layout()
    return figura


def navegadores(res: Resultado) -> Figure:
    figura, ejes = lienzo("Visitas por navegador")
    conteo = res.resumen.navegadores
    if conteo:
        orden = res.evidencia.navegadores
        tonos = [PALETA[orden.index(n) % len(PALETA)] if n in orden else LINEA for n in conteo]
        porciones = ejes.pie(
            list(conteo.values()), colors=tonos, wedgeprops={"width": 0.45, "edgecolor": FONDO, "linewidth": 2}
        )[0]
        total = sum(conteo.values())
        etiquetas = [f"{nombre}: {valor} ({valor * 100 / total:.1f}%)" for nombre, valor in conteo.items()]
        ejes.legend(
            porciones, etiquetas, loc="upper center", bbox_to_anchor=(0.5, 0.02),
            frameon=False, fontsize=8, labelcolor=TEXTO,
        )
    else:
        ejes.axis("off")
        vacio(ejes)
    figura.tight_layout()
    return figura


def motores(res: Resultado) -> Figure:
    conteo = Counter(b.motor for b in res.busquedas).most_common(10)
    return ranking("Búsquedas por motor", conteo, "Número de búsquedas", "Motor de búsqueda")


def descargas(res: Resultado) -> Figure:
    conteo = Counter(d.dominio or "(sin sitio)" for d in res.descargas).most_common(10)
    return ranking("Descargas por sitio", conteo, "Número de descargas", "Sitio")


def cookies(res: Resultado) -> Figure:
    conteo = Counter(c.categoria for c in res.cookies).most_common()
    return ranking("Cookies por categoría", conteo, "Número de cookies", "Categoría")


FIGURAS = (sitios, horas, dias, semana, navegadores, motores, descargas, cookies)


def png(figura: Figure) -> bytes:
    salida = BytesIO()
    FigureCanvasAgg(figura)
    figura.savefig(salida, format="png", dpi=150, bbox_inches="tight", facecolor=FONDO)
    return salida.getvalue()


def generar(res: Resultado) -> dict[str, bytes]:
    return {funcion.__name__: png(funcion(res)) for funcion in FIGURAS}

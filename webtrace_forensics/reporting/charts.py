"""Generación de gráficas estadísticas forenses con Matplotlib (thread-safe via Figure)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure

from webtrace_forensics.models import AnalysisResult


def _save_fig(fig: Figure, out_path: Path) -> str:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    FigureCanvasAgg(fig)
    fig.savefig(str(out_path), dpi=160, bbox_inches="tight", facecolor=fig.get_facecolor())
    return str(out_path)


def create_top_domains_figure(result: AnalysisResult, dark: bool = False) -> Figure:
    bg = "#131722" if dark else "#FFFFFF"
    fg = "#E2E8F0" if dark else "#1E293B"
    grid_c = "#283044" if dark else "#CBD5E1"
    bar_c = "#3B82F6" if dark else "#1D4ED8"

    fig = Figure(figsize=(6.4, 3.8), facecolor=bg)
    ax = fig.add_subplot(111, facecolor=bg)
    top = result.analytics.top_domains[:10]
    if top:
        domains = [d.domain[:24] for d in reversed(top)]
        counts = [d.visit_count for d in reversed(top)]
        bars = ax.barh(domains, counts, color=bar_c, edgecolor="none", height=0.62)
        for b, val in zip(bars, counts):
            ax.text(
                b.get_width() + max(counts) * 0.015,
                b.get_y() + b.get_height() / 2,
                str(val),
                va="center",
                color=fg,
                fontsize=8.5,
                fontweight="bold",
            )
        ax.set_xlim(0, max(counts) * 1.15)
    else:
        ax.text(0.5, 0.5, "Sin visitas registradas", ha="center", va="center", color=fg)

    ax.set_title("Top 10 Sitios Web Más Visitados", color=fg, fontsize=11, fontweight="bold", pad=8)
    ax.set_xlabel("Cantidad de visitas", color=fg, fontsize=9)
    ax.tick_params(colors=fg, labelsize=8)
    ax.grid(axis="x", linestyle="--", alpha=0.35, color=grid_c)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("bottom", "left"):
        ax.spines[sp].set_color(grid_c)
    fig.tight_layout(pad=1.1)
    return fig


def create_hourly_figure(result: AnalysisResult, dark: bool = False) -> Figure:
    bg = "#131722" if dark else "#FFFFFF"
    fg = "#E2E8F0" if dark else "#1E293B"
    grid_c = "#283044" if dark else "#CBD5E1"

    fig = Figure(figsize=(6.4, 3.8), facecolor=bg)
    ax = fig.add_subplot(111, facecolor=bg)
    hours = list(range(24))
    vals = [result.analytics.hourly_counts.get(h, 0) for h in hours]
    colors = ["#F59E0B" if h in {0, 1, 2, 3, 4, 5} else "#06B6D4" for h in hours]

    ax.bar(hours, vals, color=colors, width=0.72)
    even_hours = list(range(0, 24, 2))
    ax.set_xticks(even_hours)
    ax.set_xticklabels([f"{h:02d}" for h in even_hours], fontsize=8)
    ax.set_title(
        "Actividad por Hora UTC (Ámbar = 00–05h)",
        color=fg,
        fontsize=11,
        fontweight="bold",
        pad=8,
    )
    ax.set_xlabel("Hora UTC", color=fg, fontsize=9)
    ax.set_ylabel("Eventos web", color=fg, fontsize=9)
    ax.tick_params(colors=fg, labelsize=8)
    ax.grid(axis="y", linestyle="--", alpha=0.35, color=grid_c)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("bottom", "left"):
        ax.spines[sp].set_color(grid_c)
    fig.tight_layout(pad=1.1)
    return fig


def create_daily_timeline_figure(result: AnalysisResult, dark: bool = False) -> Figure:
    bg = "#131722" if dark else "#FFFFFF"
    fg = "#E2E8F0" if dark else "#1E293B"
    grid_c = "#283044" if dark else "#CBD5E1"

    fig = Figure(figsize=(6.4, 3.8), facecolor=bg)
    ax = fig.add_subplot(111, facecolor=bg)
    daily = result.analytics.daily_counts
    if daily:
        dates = sorted(daily.keys())
        vis = [daily[d]["visits"] for d in dates]
        sch = [daily[d]["searches"] for d in dates]
        dls = [daily[d]["downloads"] for d in dates]
        x = list(range(len(dates)))
        ax.bar(x, vis, label="Visitas", color="#3B82F6", width=0.58)
        ax.bar(x, sch, bottom=vis, label="Búsquedas", color="#10B981", width=0.58)
        bottom2 = [v + s for v, s in zip(vis, sch)]
        ax.bar(x, dls, bottom=bottom2, label="Descargas", color="#EF4444", width=0.58)
        step = max(1, len(dates) // 8)
        ax.set_xticks(x[::step])
        ax.set_xticklabels(dates[::step], rotation=18, ha="right", fontsize=8)
        leg = ax.legend(frameon=False, fontsize=8)
        for text in leg.get_texts():
            text.set_color(fg)
    else:
        ax.text(0.5, 0.5, "Sin fechas registradas", ha="center", va="center", color=fg)

    ax.set_title("Cronología Diaria de Actividad Web", color=fg, fontsize=11, fontweight="bold", pad=8)
    ax.set_ylabel("Eventos por día", color=fg, fontsize=9)
    ax.tick_params(colors=fg, labelsize=8)
    ax.grid(axis="y", linestyle="--", alpha=0.35, color=grid_c)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("bottom", "left"):
        ax.spines[sp].set_color(grid_c)
    fig.tight_layout(pad=1.1)
    return fig


def create_browsers_and_findings_figure(result: AnalysisResult, dark: bool = False) -> Figure:
    bg = "#131722" if dark else "#FFFFFF"
    fg = "#E2E8F0" if dark else "#1E293B"
    grid_c = "#283044" if dark else "#CBD5E1"

    fig = Figure(figsize=(6.4, 3.8), facecolor=bg)
    ax1 = fig.add_subplot(121, facecolor=bg)
    ax2 = fig.add_subplot(122, facecolor=bg)

    bcounts = {k: v for k, v in result.analytics.browser_counts.items() if v > 0}
    if bcounts:
        labels = list(bcounts.keys())
        sizes = list(bcounts.values())
        palette = ["#3B82F6", "#06B6D4", "#F97316", "#A855F7", "#10B981"]
        wedges, _, autotexts = ax1.pie(
            sizes,
            labels=None,
            autopct="%1.1f%%",
            pctdistance=0.75,
            startangle=140,
            colors=palette[: len(labels)],
            wedgeprops={"width": 0.48, "edgecolor": bg},
            textprops={"fontsize": 7.5},
        )
        for at in autotexts:
            at.set_color("#FFFFFF" if dark else "#0F172A")
            at.set_fontsize(7.5)
            at.set_fontweight("bold")
        leg = ax1.legend(
            wedges,
            labels,
            loc="upper center",
            bbox_to_anchor=(0.5, -0.02),
            ncol=1,
            frameon=False,
            fontsize=7.5,
        )
        for text in leg.get_texts():
            text.set_color(fg)
    else:
        ax1.text(0.5, 0.5, "Sin datos", ha="center", va="center", color=fg)
    ax1.set_title("Por Navegador", color=fg, fontsize=10, fontweight="bold", pad=6)

    sev_counts = Counter(f.severity for f in result.findings)
    sevs = ["ALTA", "MEDIA", "BAJA"]
    svals = [sev_counts.get(s, 0) for s in sevs]
    scols = ["#EF4444", "#F59E0B", "#3B82F6"]
    ax2.bar(sevs, svals, color=scols, width=0.5)
    for i, val in enumerate(svals):
        ax2.text(i, val + 0.08, str(val), ha="center", color=fg, fontweight="bold", fontsize=8.5)
    ax2.set_ylim(0, max(svals + [1]) * 1.25)
    ax2.set_title("Severidad Hallazgos", color=fg, fontsize=10, fontweight="bold", pad=6)
    ax2.tick_params(colors=fg, labelsize=8)
    ax2.grid(axis="y", linestyle="--", alpha=0.3, color=grid_c)
    for sp in ("top", "right"):
        ax2.spines[sp].set_visible(False)
    for sp in ("bottom", "left"):
        ax2.spines[sp].set_color(grid_c)

    fig.tight_layout(pad=1.0)
    return fig


def generate_all_charts(result: AnalysisResult, charts_dir: Path) -> dict[str, str]:
    """Genera los PNG en alta resolución para incrustar en los reportes HTML y PDF."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    return {
        "top_domains": _save_fig(
            create_top_domains_figure(result, dark=False), charts_dir / "chart_top_domains.png"
        ),
        "hourly_activity": _save_fig(
            create_hourly_figure(result, dark=False), charts_dir / "chart_hourly_activity.png"
        ),
        "daily_timeline": _save_fig(
            create_daily_timeline_figure(result, dark=False), charts_dir / "chart_daily_timeline.png"
        ),
        "browsers_findings": _save_fig(
            create_browsers_and_findings_figure(result, dark=False),
            charts_dir / "chart_browsers_findings.png",
        ),
    }

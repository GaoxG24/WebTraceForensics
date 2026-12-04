"""Etapa 6: Generación de informe técnico forense en HTML con las 10 secciones obligatorias."""

from __future__ import annotations

import base64
from pathlib import Path

from jinja2 import Environment, select_autoescape

from webtrace_forensics.models import AnalysisResult

REPORT_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <title>Informe Pericial - {{ r.case.case_number }} | WebTraceForensics</title>
  <style>
    @page { size: A4; margin: 16mm 14mm; }
    * { box-sizing: border-box; }
    body {
      font-family: "Segoe UI", "Liberation Sans", Arial, sans-serif;
      color: #1e293b;
      background: #f8fafc;
      margin: 0;
      padding: 24px;
      line-height: 1.5;
      font-size: 13px;
    }
    .report-sheet {
      max-width: 1080px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 8px;
      padding: 28px 34px;
    }
    .cover-header {
      border-bottom: 3px solid #1d4ed8;
      padding-bottom: 14px;
      margin-bottom: 22px;
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
    }
    .cover-title h1 { margin: 0; font-size: 22px; color: #0f172a; }
    .cover-title p { margin: 4px 0 0; color: #475569; font-size: 13px; }
    .badge-case {
      background: #eff6ff;
      color: #1d4ed8;
      border: 1px solid #bfdbfe;
      padding: 6px 12px;
      border-radius: 6px;
      font-weight: 700;
      font-size: 12px;
    }
    h2 {
      color: #0f172a;
      font-size: 16px;
      border-left: 4px solid #1d4ed8;
      padding-left: 10px;
      margin-top: 24px;
      margin-bottom: 10px;
      background: #f1f5f9;
      padding-top: 5px;
      padding-bottom: 5px;
    }
    h3 { font-size: 14px; color: #1e3a8a; margin: 14px 0 6px; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin: 12px 0 18px;
    }
    .kpi-card {
      background: #f8fafc;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      padding: 10px 12px;
      text-align: center;
    }
    .kpi-val { font-size: 20px; font-weight: 700; color: #1d4ed8; }
    .kpi-lbl { font-size: 11px; color: #475569; text-transform: uppercase; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 10px 0 16px;
      font-size: 11.5px;
      table-layout: fixed;
      word-wrap: break-word;
    }
    th, td {
      border: 1px solid #cbd5e1;
      padding: 6px 8px;
      text-align: left;
      vertical-align: top;
    }
    th { background: #1e293b; color: #ffffff; font-weight: 600; }
    tr:nth-child(even) td { background: #f8fafc; }
    .kv-table th { width: 28%; background: #f1f5f9; color: #0f172a; }
    .mono { font-family: "JetBrains Mono", "Consolas", monospace; font-size: 10.5px; }
    .finding-box {
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      padding: 10px 14px;
      margin-bottom: 10px;
      background: #ffffff;
    }
    .sev-ALTA { border-left: 5px solid #dc2626; }
    .sev-MEDIA { border-left: 5px solid #d97706; }
    .sev-BAJA { border-left: 5px solid #2563eb; }
    .pill {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 10.5px;
      font-weight: 700;
      color: #fff;
    }
    .pill-ALTA { background: #dc2626; }
    .pill-MEDIA { background: #d97706; }
    .pill-BAJA { background: #2563eb; }
    .charts-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 14px;
      margin-top: 10px;
    }
    .chart-box {
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      padding: 8px;
      text-align: center;
      background: #fff;
    }
    .chart-box img { max-width: 100%; height: auto; }
    ul { margin: 6px 0 12px; padding-left: 20px; }
    footer {
      margin-top: 26px;
      border-top: 1px solid #cbd5e1;
      padding-top: 10px;
      font-size: 11px;
      color: #64748b;
      text-align: center;
    }
  </style>
</head>
<body>
<div class="report-sheet">
  <div class="cover-header">
    <div class="cover-title">
      <h1>INFORME TÉCNICO DE ANÁLISIS FORENSE WEB</h1>
      <p>Generado por <strong>WebTraceForensics</strong> &mdash; Tema 4: Análisis de Historial de Navegación Web</p>
    </div>
    <div class="badge-case">{{ r.case.case_number }}</div>
  </div>

  <h2>1. Información General del Caso</h2>
  <table class="kv-table">
    <tr><th>Número de Caso</th><td>{{ r.case.case_number }}</td></tr>
    <tr><th>Nombre del Caso</th><td>{{ r.case.case_name }}</td></tr>
    <tr><th>Investigador Responsable</th><td>{{ r.case.investigator }}</td></tr>
    <tr><th>Fecha del Análisis</th><td>{{ r.case.analysis_date }}</td></tr>
    <tr><th>Tipo de Evidencia</th><td>{{ r.case.evidence_type }}</td></tr>
    <tr><th>Descripción del Caso</th><td>{{ r.case.description }}</td></tr>
    <tr><th>Observaciones</th><td>{{ r.case.observations }}</td></tr>
  </table>

  <h2>2. Información de la Evidencia</h2>
  <table class="kv-table">
    <tr><th>Nombre de la Evidencia</th><td>{{ r.evidence.evidence_name }}</td></tr>
    <tr><th>Ruta / Origen</th><td class="mono">{{ r.evidence.evidence_path }}</td></tr>
    <tr><th>Modalidad de Fuente</th><td>{{ r.evidence.source_mode }}</td></tr>
    <tr><th>Tamaño Total</th><td>{{ "{:,}".format(r.evidence.size_bytes) }} bytes</td></tr>
    <tr><th>Sistema de Archivos</th><td>{{ r.evidence.filesystem_type }}</td></tr>
    <tr><th>Distribución de Particiones</th><td>{{ r.evidence.partition_layout }}</td></tr>
    <tr><th>Sistema Operativo Identificado</th><td>{{ r.evidence.detected_os }}</td></tr>
    <tr><th>Usuarios Encontrados</th><td>{{ r.evidence.users_found | join(", ") }}</td></tr>
    <tr><th>Navegadores Detectados</th><td>{{ r.evidence.browsers_found | join(", ") or "N/D" }}</td></tr>
    <tr><th>Información Relevante</th><td>{{ r.evidence.relevant_info }}</td></tr>
  </table>

  {% if r.evidence.android_info %}
  <h3>Metadatos del Dispositivo Android (ADB)</h3>
  <table class="kv-table">
    <tr><th>Marca y Modelo</th><td>{{ r.evidence.android_info.brand }} {{ r.evidence.android_info.model }}</td></tr>
    <tr><th>Número de Serie</th><td class="mono">{{ r.evidence.android_info.serial }}</td></tr>
    <tr><th>Versión de Android</th><td>{{ r.evidence.android_info.android_version }} (SDK {{ r.evidence.android_info.sdk_level }})</td></tr>
    <tr><th>Nombre del Dispositivo</th><td>{{ r.evidence.android_info.device_name }}</td></tr>
    <tr><th>Capacidad de Almacenamiento</th><td>{{ r.evidence.android_info.storage_summary }}</td></tr>
    <tr><th>Navegadores Identificados</th><td>{{ r.evidence.android_info.browser_apps | join(", ") or "N/D" }}</td></tr>
    <tr><th>Fecha y Hora de Adquisición</th><td>{{ r.evidence.android_info.acquisition_time }}</td></tr>
  </table>
  {% endif %}

  <h2>3. Validación de Integridad</h2>
  <p>Se calcularon los digests criptográficos MD5, SHA-1 y SHA-256 antes de procesar las bases de datos y sobre cada copia de trabajo extraída en modo solo lectura:</p>
  <table>
    <thead>
      <tr>
        <th style="width:18%">Archivo</th>
        <th style="width:18%">Rol</th>
        <th style="width:10%">Tamaño (B)</th>
        <th style="width:18%">MD5</th>
        <th style="width:18%">SHA-1</th>
        <th style="width:18%">SHA-256</th>
      </tr>
    </thead>
    <tbody>
      {% for h in r.hashes %}
      <tr>
        <td><strong>{{ h.file_name }}</strong></td>
        <td>{{ h.role }}<br><small>{{ h.notes }}</small></td>
        <td>{{ "{:,}".format(h.size_bytes) }}</td>
        <td class="mono">{{ h.md5 }}</td>
        <td class="mono">{{ h.sha1 }}</td>
        <td class="mono">{{ h.sha256 }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h2>4. Metodología Utilizada</h2>
  <ol>
    <li><strong>Preservación y Verificación Previa:</strong> Cálculo de hashes MD5, SHA-1 y SHA-256 de la evidencia origen antes de su manipulación.</li>
    <li><strong>Adquisición / Extracción en Solo Lectura:</strong> Inspección de particiones/sistemas de archivos mediante The Sleuth Kit (o lectura no destructiva de perfiles/ADB) y extracción a directorio de trabajo temporal sin alterar el medio original.</li>
    <li><strong>Análisis Multi-Navegador:</strong> Lectura inmutable SQLite (<code>?mode=ro&amp;immutable=1</code>) combinada con el motor forense <code>pyhindsight</code> para Chromium (Chrome, Edge, Brave, Opera) y Mozilla Firefox (<code>places.sqlite</code> / <code>cookies.sqlite</code>).</li>
    <li><strong>Correlación Temporal y Detección Heurística:</strong> Unificación de marcas temporales (WebKit/FILETIME y PRTime) a UTC, extracción de consultas de búsqueda y aplicación de reglas de riesgo investigativo.</li>
  </ol>

  <h2>5. Herramientas Empleadas</h2>
  <ul>
    {% for tool in r.tools_used %}
    <li>{{ tool }}</li>
    {% endfor %}
  </ul>

  <h2>6. Resultados del Análisis</h2>
  <div class="kpi-grid">
    <div class="kpi-card"><div class="kpi-val">{{ r.analytics.total_visits }}</div><div class="kpi-lbl">Visitas Web</div></div>
    <div class="kpi-card"><div class="kpi-val">{{ r.analytics.total_searches }}</div><div class="kpi-lbl">Búsquedas</div></div>
    <div class="kpi-card"><div class="kpi-val">{{ r.analytics.total_downloads }}</div><div class="kpi-lbl">Descargas</div></div>
    <div class="kpi-card"><div class="kpi-val">{{ r.analytics.total_cookies }}</div><div class="kpi-lbl">Cookies</div></div>
  </div>
  <p>
    <strong>Rango temporal observado:</strong> {{ r.analytics.first_activity_utc }} &rarr; {{ r.analytics.last_activity_utc }} |
    <strong>Dominios únicos:</strong> {{ r.analytics.unique_domains }} |
    <strong>Franja pico:</strong> {{ r.analytics.peak_hour }}
  </p>

  <h3>6.1 Sitios Web Más Visitados (Top 15)</h3>
  <table>
    <thead><tr><th>Dominio</th><th>Visitas</th><th>URLs Únicas</th><th>Descargas</th><th>Primera Visita (UTC)</th><th>Última Visita (UTC)</th></tr></thead>
    <tbody>
      {% for d in r.analytics.top_domains[:15] %}
      <tr>
        <td><strong>{{ d.domain }}</strong></td>
        <td>{{ d.visit_count }}</td>
        <td>{{ d.unique_urls }}</td>
        <td>{{ d.downloads_count }}</td>
        <td>{{ d.first_seen_utc }}</td>
        <td>{{ d.last_seen_utc }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h3>6.2 Búsquedas Realizadas</h3>
  <table>
    <thead><tr><th style="width:19%">Fecha/Hora UTC</th><th style="width:14%">Navegador</th><th style="width:14%">Motor</th><th style="width:26%">Consulta</th><th style="width:27%">URL</th></tr></thead>
    <tbody>
      {% for s in r.searches[:50] %}
      <tr>
        <td>{{ s.timestamp_utc }}</td>
        <td>{{ s.browser }}</td>
        <td>{{ s.engine }}</td>
        <td><strong>{{ s.query }}</strong></td>
        <td class="mono">{{ s.url }}</td>
      </tr>
      {% else %}
      <tr><td colspan="5">No se registraron búsquedas web.</td></tr>
      {% endfor %}
    </tbody>
  </table>

  <h3>6.3 Descargas Detectadas</h3>
  <table>
    <thead><tr><th style="width:19%">Fecha/Hora UTC</th><th style="width:13%">Navegador</th><th style="width:18%">Archivo</th><th style="width:12%">Riesgo / Estado</th><th style="width:38%">URL de Origen / Ruta</th></tr></thead>
    <tbody>
      {% for d in r.downloads[:50] %}
      <tr>
        <td>{{ d.timestamp_utc }}</td>
        <td>{{ d.browser }}</td>
        <td><strong>{{ d.file_name }}</strong></td>
        <td>{{ d.danger_level }} / {{ d.state }}</td>
        <td class="mono">{{ d.url }}<br><small>Destino: {{ d.target_path }}</small></td>
      </tr>
      {% else %}
      <tr><td colspan="5">No se registraron descargas.</td></tr>
      {% endfor %}
    </tbody>
  </table>

  <h2>7. Hallazgos Relevantes</h2>
  {% for f in r.findings %}
  <div class="finding-box sev-{{ f.severity }}">
    <div>
      <span class="pill pill-{{ f.severity }}">{{ f.severity }}</span>
      <strong>[{{ f.finding_id }}] {{ f.title }}</strong> &mdash; <em>{{ f.category }}</em>
    </div>
    <p style="margin:6px 0">{{ f.description }}</p>
    {% if f.evidence_refs %}
    <ul class="mono">
      {% for ref in f.evidence_refs %}
      <li>{{ ref }}</li>
      {% endfor %}
    </ul>
    {% endif %}
    {% if f.recommendation %}
    <p style="margin:4px 0; color:#334155;"><strong>Recomendación pericial:</strong> {{ f.recommendation }}</p>
    {% endif %}
  </div>
  {% else %}
  <p>No se generaron alertas heurísticas para los criterios evaluados.</p>
  {% endfor %}

  <h2>8. Evidencia Gráfica</h2>
  <div class="charts-grid">
    {% for key, b64 in chart_images.items() %}
    <div class="chart-box">
      <img src="data:image/png;base64,{{ b64 }}" alt="Gráfico forense {{ key }}" />
    </div>
    {% endfor %}
  </div>

  <h2>9. Conclusiones Técnicas</h2>
  <ul>
    {% for c in r.conclusions %}
    <li>{{ c }}</li>
    {% endfor %}
  </ul>

  <h2>10. Anexos</h2>
  <h3>10.1 Cronología Unificada de Navegación (Primeros 60 eventos)</h3>
  <table>
    <thead><tr><th style="width:19%">Fecha/Hora UTC</th><th style="width:10%">Tipo</th><th style="width:13%">Navegador</th><th style="width:16%">Dominio</th><th style="width:42%">Resumen</th></tr></thead>
    <tbody>
      {% for ev in r.timeline[:60] %}
      <tr>
        <td>{{ ev.timestamp_utc }}</td>
        <td>{{ ev.event_type }}</td>
        <td>{{ ev.browser }}</td>
        <td>{{ ev.domain }}</td>
        <td><strong>{{ ev.summary }}</strong><br><small class="mono">{{ ev.detail[:140] }}</small></td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h3>10.2 Bitácora Técnica de Herramientas y Artefactos</h3>
  <ul>
    {% for log_line in r.evidence.tool_logs %}
    <li class="mono">{{ log_line }}</li>
    {% endfor %}
  </ul>

  <footer>
    Documento generado automáticamente por WebTraceForensics &mdash; Ciberinformática (UTP - FISC)
  </footer>
</div>
</body>
</html>
"""


def _encode_charts_b64(chart_paths: dict[str, str]) -> dict[str, str]:
    encoded: dict[str, str] = {}
    for key, pstr in chart_paths.items():
        p = Path(pstr)
        if p.exists():
            encoded[key] = base64.b64encode(p.read_bytes()).decode("ascii")
    return encoded


def render_html_string(result: AnalysisResult) -> str:
    """Renderiza el informe completo HTML autocontenido con las 10 secciones mínimas."""
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    tmpl = env.from_string(REPORT_HTML_TEMPLATE)
    return tmpl.render(r=result, chart_images=_encode_charts_b64(result.chart_paths))


def export_html_report(result: AnalysisResult, output_path: Path) -> Path:
    """Escribe el informe técnico HTML autocontenido en `output_path`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_text = render_html_string(result)
    output_path.write_text(html_text, encoding="utf-8")
    return output_path

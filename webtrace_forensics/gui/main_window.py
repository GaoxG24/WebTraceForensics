"""Ventana principal PySide6 de WebTraceForensics con navegación por las 6 etapas forenses."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from PySide6.QtCore import Qt, QThread, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from webtrace_forensics.core import adb_adapter, case_manager, tsk_adapter
from webtrace_forensics.core.pipeline import run_forensic_pipeline
from webtrace_forensics.gui.theme import DARK_QSS, LIGHT_QSS
from webtrace_forensics.models import AnalysisResult, CaseInfo
from webtrace_forensics.reporting.charts import (
    create_browsers_and_findings_figure,
    create_daily_timeline_figure,
    create_hourly_figure,
    create_top_domains_figure,
)
from webtrace_forensics.reporting.html_report import export_html_report, render_html_string
from webtrace_forensics.reporting.pdf_report import export_pdf_report


class AnalysisWorker(QThread):
    """Hilo en segundo plano para ejecutar el pipeline forense sin bloquear la GUI."""

    progress = Signal(int, str)
    finished_ok = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        case: CaseInfo,
        source_mode: str,
        source_path: Path | None,
        work_dir: Path,
        adb_serial: str | None,
        custom_watchwords: list[str],
    ) -> None:
        super().__init__()
        self.case = case
        self.source_mode = source_mode
        self.source_path = source_path
        self.work_dir = work_dir
        self.adb_serial = adb_serial
        self.custom_watchwords = custom_watchwords

    def run(self) -> None:
        try:
            res = run_forensic_pipeline(
                case=self.case,
                source_mode=self.source_mode,
                source_path=self.source_path,
                work_dir=self.work_dir,
                adb_serial=self.adb_serial,
                custom_watchwords=self.custom_watchwords,
                progress_cb=lambda pct, msg: self.progress.emit(pct, msg),
            )
            self.finished_ok.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


def _make_table(headers: list[str]) -> QTableWidget:
    tbl = QTableWidget(0, len(headers))
    tbl.setHorizontalHeaderLabels(headers)
    tbl.setAlternatingRowColors(True)
    tbl.setWordWrap(True)
    tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    tbl.setSortingEnabled(True)
    tbl.verticalHeader().setVisible(False)
    tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    tbl.horizontalHeader().setStretchLastSection(True)
    return tbl


def _populate_table(
    tbl: QTableWidget,
    rows: list[list[str]],
    tag_col: int | None = None,
    col_widths: list[int] | None = None,
) -> None:
    tbl.setSortingEnabled(False)
    tbl.setRowCount(len(rows))
    for r_idx, row in enumerate(rows):
        for c_idx, val in enumerate(row):
            item = QTableWidgetItem(val)
            if tag_col is not None and c_idx == tag_col:
                up = val.upper()
                if "ALTA" in up or "RIESGO" in up or "DANGER" in up:
                    item.setForeground(QColor("#f87171"))
                elif "MEDIA" in up or "ATÍPICO" in up or "CONSULTA" in up:
                    item.setForeground(QColor("#fbbf24"))
                elif "VERIFICADO" in up or "SAFE" in up:
                    item.setForeground(QColor("#34d399"))
            tbl.setItem(r_idx, c_idx, item)
    if col_widths:
        for idx, w in enumerate(col_widths):
            if idx < tbl.columnCount():
                tbl.setColumnWidth(idx, w)
    else:
        tbl.resizeColumnsToContents()
        for col in range(tbl.columnCount()):
            if tbl.columnWidth(col) > 250:
                tbl.setColumnWidth(col, 250)
    tbl.resizeRowsToContents()
    tbl.setSortingEnabled(True)


class MainWindow(QMainWindow):
    """Ventana principal de WebTraceForensics (Etapas 1 a 6)."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("WebTraceForensics v1.0 — Análisis Forense de Historial Web")
        self.resize(1320, 840)

        self.dark_mode = True
        self.result: AnalysisResult | None = None
        self.worker: AnalysisWorker | None = None
        self.work_dir = Path(tempfile.mkdtemp(prefix="webtrace_case_"))

        self._build_ui()
        self._apply_theme()
        self._switch_stage(0)

    def _project_root(self) -> Path:
        return Path(__file__).resolve().parents[2]

    def _apply_theme(self) -> None:
        qss = DARK_QSS if self.dark_mode else LIGHT_QSS
        QApplication.instance().setStyleSheet(qss)
        self.theme_btn.setText("Modo Claro" if self.dark_mode else "Modo Oscuro")
        if self.result is not None:
            self._render_charts_stage()

    def _toggle_theme(self) -> None:
        self.dark_mode = not self.dark_mode
        self._apply_theme()

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(8)

        # Barra superior
        top_bar = QFrame()
        top_bar.setObjectName("TopBar")
        top_lay = QHBoxLayout(top_bar)
        top_lay.setContentsMargins(12, 8, 12, 8)

        title_lbl = QLabel("WebTraceForensics")
        title_lbl.setStyleSheet("font-size: 18px; font-weight: 800;")
        sub_lbl = QLabel("Suite Forense de Historial Web | Python + pyhindsight + The Sleuth Kit + ADB")
        sub_lbl.setStyleSheet("color: #94a3b8; font-size: 12px;")
        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)
        top_lay.addLayout(title_col)
        top_lay.addStretch()

        self.demo_btn = QPushButton("Cargar Evidencia de Prueba")
        self.demo_btn.clicked.connect(self._load_demo_evidence)
        top_lay.addWidget(self.demo_btn)

        self.run_btn = QPushButton("Ejecutar Análisis Forense")
        self.run_btn.setObjectName("PrimaryBtn")
        self.run_btn.clicked.connect(self._start_analysis)
        top_lay.addWidget(self.run_btn)

        self.theme_btn = QPushButton("Modo Claro")
        self.theme_btn.clicked.connect(self._toggle_theme)
        top_lay.addWidget(self.theme_btn)

        root_layout.addWidget(top_bar)

        # Cuerpo principal: Sidebar + Stack
        body_lay = QHBoxLayout()
        body_lay.setSpacing(8)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(250)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(10, 12, 10, 12)
        sb_lay.setSpacing(6)

        sb_hdr = QLabel("FLUJO FORENSE (6 ETAPAS)")
        sb_hdr.setStyleSheet("font-size: 11px; font-weight: 700; color: #94a3b8;")
        sb_lay.addWidget(sb_hdr)

        self.nav_buttons: list[QPushButton] = []
        stage_names = [
            "1. Gestión del Caso",
            "2. Evidencia y Adquisición",
            "3. Integridad (Hashes)",
            "4. Análisis Web y Cronología",
            "5. Hallazgos Investigativos",
            "6. Gráficos e Informe",
        ]
        for idx, label in enumerate(stage_names):
            btn = QPushButton(label)
            btn.setObjectName("NavBtn")
            btn.setProperty("active", False)
            btn.clicked.connect(lambda _checked=False, i=idx: self._switch_stage(i))
            sb_lay.addWidget(btn)
            self.nav_buttons.append(btn)

        sb_lay.addStretch()

        # Tarjeta de estado de herramientas integradas
        tools_card = QFrame()
        tools_card.setObjectName("Card")
        tc_lay = QVBoxLayout(tools_card)
        tc_lay.setContentsMargins(10, 8, 10, 8)
        tc_hdr = QLabel("Herramientas Integradas")
        tc_hdr.setStyleSheet("font-weight: 700; font-size: 12px;")
        tc_lay.addWidget(tc_hdr)
        tsk_ok = any(tsk_adapter.available_tsk_tools().values())
        adb_ok = adb_adapter.is_adb_available()
        tc_lay.addWidget(QLabel(f"• pyhindsight: Activo"))
        tc_lay.addWidget(QLabel(f"• SQLite RO: Activo"))
        tc_lay.addWidget(QLabel(f"• The Sleuth Kit: {'Activo' if tsk_ok else 'No en PATH'}"))
        tc_lay.addWidget(QLabel(f"• ADB Android: {'Activo' if adb_ok else 'No en PATH'}"))
        sb_lay.addWidget(tools_card)

        body_lay.addWidget(sidebar)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_stage1_case())
        self.stack.addWidget(self._build_stage2_evidence())
        self.stack.addWidget(self._build_stage3_hashes())
        self.stack.addWidget(self._build_stage4_analysis())
        self.stack.addWidget(self._build_stage5_findings())
        self.stack.addWidget(self._build_stage6_report())
        body_lay.addWidget(self.stack, 1)

        root_layout.addLayout(body_lay, 1)

        # Barra inferior de progreso y estado
        status_bar = QHBoxLayout()
        self.status_lbl = QLabel("Listo. Configure el caso o cargue la evidencia de prueba.")
        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(260)
        self.progress_bar.setValue(0)
        status_bar.addWidget(self.status_lbl, 1)
        status_bar.addWidget(self.progress_bar)
        root_layout.addLayout(status_bar)

    def _switch_stage(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, btn in enumerate(self.nav_buttons):
            btn.setProperty("active", i == idx)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    # ------------------------------------------------------------------
    # Etapa 1: Gestión del Caso
    # ------------------------------------------------------------------
    def _build_stage1_case(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(18, 16, 18, 16)

        hdr = QLabel("Etapa 1: Registro de Generales del Caso Forense (Sección 5.1)")
        hdr.setStyleSheet("font-size: 16px; font-weight: 700;")
        c_lay.addWidget(hdr)

        defaults = CaseInfo()
        form = QFormLayout()
        form.setSpacing(10)

        self.case_num_in = QLineEdit(defaults.case_number)
        self.case_name_in = QLineEdit(defaults.case_name)
        self.case_inv_in = QLineEdit(defaults.investigator)
        self.case_date_in = QLineEdit(defaults.analysis_date)
        self.case_evtype_in = QComboBox()
        self.case_evtype_in.setEditable(True)
        self.case_evtype_in.addItems(
            [
                "Imagen forense de disco (.img / .dd / .raw / .E01)",
                "Perfiles locales / exportados de navegadores web",
                "Dispositivo móvil Android conectado vía ADB",
                "Evidencia mixta (Dataset sintético / público)",
            ]
        )
        self.case_desc_in = QPlainTextEdit(defaults.description)
        self.case_desc_in.setFixedHeight(75)
        self.case_obs_in = QPlainTextEdit(defaults.observations)
        self.case_obs_in.setFixedHeight(75)
        self.watchwords_in = QLineEdit("exfiltrar, borrar historial, payload, pastebin, transfer.sh")

        form.addRow("Número de caso (*):", self.case_num_in)
        form.addRow("Nombre del caso (*):", self.case_name_in)
        form.addRow("Investigador responsable (*):", self.case_inv_in)
        form.addRow("Fecha del análisis (*):", self.case_date_in)
        form.addRow("Tipo de evidencia (*):", self.case_evtype_in)
        form.addRow("Descripción del caso:", self.case_desc_in)
        form.addRow("Observaciones:", self.case_obs_in)
        form.addRow("Palabras clave alerta (coma):", self.watchwords_in)
        c_lay.addLayout(form)

        btn_row = QHBoxLayout()
        save_btn = QPushButton("Guardar Caso (.json)")
        save_btn.clicked.connect(self._on_save_case)
        load_btn = QPushButton("Cargar Caso (.json)")
        load_btn.clicked.connect(self._on_load_case)
        next_btn = QPushButton("Continuar a Evidencia ->")
        next_btn.setObjectName("PrimaryBtn")
        next_btn.clicked.connect(lambda: self._switch_stage(1))
        btn_row.addWidget(save_btn)
        btn_row.addWidget(load_btn)
        btn_row.addStretch()
        btn_row.addWidget(next_btn)
        c_lay.addLayout(btn_row)

        lay.addWidget(card)
        lay.addStretch()
        return w

    def _current_case_info(self) -> CaseInfo:
        return CaseInfo(
            case_number=self.case_num_in.text().strip(),
            case_name=self.case_name_in.text().strip(),
            investigator=self.case_inv_in.text().strip(),
            analysis_date=self.case_date_in.text().strip(),
            evidence_type=self.case_evtype_in.currentText().strip(),
            description=self.case_desc_in.toPlainText().strip(),
            observations=self.case_obs_in.toPlainText().strip(),
        )

    def _on_save_case(self) -> None:
        path_str, _ = QFileDialog.getSaveFileName(self, "Guardar caso JSON", "caso.json", "JSON (*.json)")
        if path_str:
            case_manager.save_case(self._current_case_info(), Path(path_str))
            self.status_lbl.setText(f"Caso guardado en {path_str}")

    def _on_load_case(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(self, "Cargar caso JSON", "", "JSON (*.json)")
        if not path_str:
            return
        info = case_manager.load_case(Path(path_str))
        self.case_num_in.setText(info.case_number)
        self.case_name_in.setText(info.case_name)
        self.case_inv_in.setText(info.investigator)
        self.case_date_in.setText(info.analysis_date)
        self.case_evtype_in.setCurrentText(info.evidence_type)
        self.case_desc_in.setPlainText(info.description)
        self.case_obs_in.setPlainText(info.observations)
        self.status_lbl.setText(f"Caso cargado desde {path_str}")

    # ------------------------------------------------------------------
    # Etapa 2: Evidencia y Adquisición
    # ------------------------------------------------------------------
    def _build_stage2_evidence(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)

        sel_card = QFrame()
        sel_card.setObjectName("Card")
        sc_lay = QVBoxLayout(sel_card)
        sc_lay.setContentsMargins(16, 14, 16, 14)

        hdr = QLabel("Etapa 2: Selección e Identificación de la Evidencia (Sección 5.2)")
        hdr.setStyleSheet("font-size: 16px; font-weight: 700;")
        sc_lay.addWidget(hdr)

        self.mode_group = QButtonGroup(self)
        self.rb_image = QRadioButton("Imagen Forense de Disco (.img, .dd, .raw, .E01) [The Sleuth Kit]")
        self.rb_profiles = QRadioButton("Carpeta de Perfiles / Bases SQLite (Chrome, Edge, Firefox, Brave, Dataset)")
        self.rb_adb = QRadioButton("Dispositivo Android conectado vía USB (ADB)")
        self.rb_image.setChecked(True)
        for rb in (self.rb_image, self.rb_profiles, self.rb_adb):
            self.mode_group.addButton(rb)
            sc_lay.addWidget(rb)

        path_row = QHBoxLayout()
        self.ev_path_in = QLineEdit()
        self.ev_path_in.setPlaceholderText("Seleccione archivo de imagen .img/.dd/.E01 o carpeta de perfiles...")
        browse_file_btn = QPushButton("Elegir Imagen...")
        browse_file_btn.clicked.connect(self._browse_image_file)
        browse_dir_btn = QPushButton("Elegir Carpeta...")
        browse_dir_btn.clicked.connect(self._browse_profiles_dir)
        path_row.addWidget(self.ev_path_in, 1)
        path_row.addWidget(browse_file_btn)
        path_row.addWidget(browse_dir_btn)
        sc_lay.addLayout(path_row)

        adb_row = QHBoxLayout()
        self.adb_combo = QComboBox()
        self.adb_combo.setMinimumWidth(340)
        adb_ref_btn = QPushButton("Detectar Dispositivos ADB")
        adb_ref_btn.clicked.connect(self._refresh_adb_devices)
        adb_row.addWidget(QLabel("Dispositivo ADB:"))
        adb_row.addWidget(self.adb_combo, 1)
        adb_row.addWidget(adb_ref_btn)
        sc_lay.addLayout(adb_row)

        lay.addWidget(sel_card)

        res_card = QFrame()
        res_card.setObjectName("Card")
        rc_lay = QVBoxLayout(res_card)
        rc_lay.setContentsMargins(16, 14, 16, 14)
        rc_hdr = QLabel("Metadatos Identificados y Artefactos Extraídos")
        rc_hdr.setStyleSheet("font-size: 14px; font-weight: 700;")
        rc_lay.addWidget(rc_hdr)

        self.ev_meta_box = QPlainTextEdit()
        self.ev_meta_box.setReadOnly(True)
        self.ev_meta_box.setFixedHeight(175)
        self.ev_meta_box.setPlainText("Ejecute el análisis forense para identificar la evidencia...")
        rc_lay.addWidget(self.ev_meta_box)

        self.artifacts_tbl = _make_table(
            ["Navegador", "Usuario", "Perfil", "Tipo Artefacto", "Inodo", "Tamaño (B)", "Origen"]
        )
        rc_lay.addWidget(self.artifacts_tbl, 1)

        lay.addWidget(res_card, 1)
        self._refresh_adb_devices()
        return w

    def _browse_image_file(self) -> None:
        fpath, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar imagen forense",
            str(self._project_root() / "sample_evidence"),
            "Imágenes forenses (*.img *.dd *.raw *.e01 *.ex01 *.iso *.bin);;Todos (*)",
        )
        if fpath:
            self.rb_image.setChecked(True)
            self.ev_path_in.setText(fpath)

    def _browse_profiles_dir(self) -> None:
        dpath = QFileDialog.getExistingDirectory(
            self,
            "Seleccionar carpeta de perfiles o bases SQLite",
            str(self._project_root() / "sample_evidence"),
        )
        if dpath:
            self.rb_profiles.setChecked(True)
            self.ev_path_in.setText(dpath)

    def _refresh_adb_devices(self) -> None:
        self.adb_combo.clear()
        devs = adb_adapter.list_connected_devices()
        if not devs:
            self.adb_combo.addItem("Ningún dispositivo ADB conectado", None)
        else:
            for d in devs:
                lbl = f"{d['serial']} [{d['state']}] {d.get('model', '')}".strip()
                self.adb_combo.addItem(lbl, d["serial"])

    def _load_demo_evidence(self) -> None:
        img_demo = self._project_root() / "sample_evidence" / "disk_images" / "caso_corporativo_004.img"
        prof_demo = self._project_root() / "sample_evidence" / "workstation_profiles"
        if img_demo.exists():
            self.rb_image.setChecked(True)
            self.ev_path_in.setText(str(img_demo))
            self.case_evtype_in.setCurrentText("Imagen forense de disco (.img / .dd / .raw / .E01)")
            self._switch_stage(1)
            self.status_lbl.setText("Imagen forense de prueba cargada. Pulsa 'Ejecutar Análisis Forense'.")
        elif prof_demo.exists():
            self.rb_profiles.setChecked(True)
            self.ev_path_in.setText(str(prof_demo))
            self._switch_stage(1)
            self.status_lbl.setText("Perfiles de prueba cargados. Pulsa 'Ejecutar Análisis Forense'.")
        else:
            QMessageBox.information(
                self,
                "Evidencia de prueba",
                "No se encontró sample_evidence/. Ejecute scripts/generate_test_evidence.py.",
            )

    # ------------------------------------------------------------------
    # Etapa 3: Integridad (Hashes)
    # ------------------------------------------------------------------
    def _build_stage3_hashes(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(16, 14, 16, 14)

        hdr = QLabel("Etapa 3: Verificación de Integridad Criptográfica (MD5 / SHA-1 / SHA-256)")
        hdr.setStyleSheet("font-size: 16px; font-weight: 700;")
        c_lay.addWidget(hdr)

        self.hashes_tbl = _make_table(
            ["Archivo", "Rol", "Tamaño (B)", "MD5", "SHA-1", "SHA-256", "Estado", "Notas"]
        )
        c_lay.addWidget(self.hashes_tbl, 1)

        btn_row = QHBoxLayout()
        exp_hash_btn = QPushButton("Exportar Hashes (.json)")
        exp_hash_btn.clicked.connect(self._export_hashes_json)
        btn_row.addStretch()
        btn_row.addWidget(exp_hash_btn)
        c_lay.addLayout(btn_row)

        lay.addWidget(card)
        return w

    def _export_hashes_json(self) -> None:
        if self.result is None:
            return
        out, _ = QFileDialog.getSaveFileName(self, "Guardar hashes JSON", "hashes.json", "JSON (*.json)")
        if out:
            payload = [h.__dict__ for h in self.result.hashes]
            Path(out).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            self.status_lbl.setText(f"Hashes exportados a {out}")

    # ------------------------------------------------------------------
    # Etapa 4: Análisis Especializado Web
    # ------------------------------------------------------------------
    def _build_stage4_analysis(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)

        # Barra de KPIs resumen
        kpi_row = QHBoxLayout()
        self.kpi_labels: dict[str, QLabel] = {}
        for key, title in (
            ("visits", "Visitas"),
            ("domains", "Dominios Únicos"),
            ("searches", "Búsquedas"),
            ("downloads", "Descargas"),
            ("cookies", "Cookies"),
        ):
            box = QFrame()
            box.setObjectName("KpiCard")
            b_lay = QVBoxLayout(box)
            b_lay.setContentsMargins(10, 8, 10, 8)
            val_lbl = QLabel("0")
            val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            val_lbl.setStyleSheet("font-size: 20px; font-weight: 800; color: #3b82f6;")
            tit_lbl = QLabel(title)
            tit_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            tit_lbl.setStyleSheet("font-size: 11px; color: #94a3b8;")
            b_lay.addWidget(val_lbl)
            b_lay.addWidget(tit_lbl)
            kpi_row.addWidget(box)
            self.kpi_labels[key] = val_lbl
        lay.addLayout(kpi_row)

        # Barra de filtro rápido
        flt_row = QHBoxLayout()
        self.filter_in = QLineEdit()
        self.filter_in.setPlaceholderText("Filtrar cronología, URLs, búsquedas, descargas o cookies por texto...")
        self.filter_in.textChanged.connect(self._refresh_stage4_tables)
        self.browser_filter = QComboBox()
        self.browser_filter.addItem("Todos los navegadores")
        self.browser_filter.currentTextChanged.connect(self._refresh_stage4_tables)
        flt_row.addWidget(QLabel("Filtro:"))
        flt_row.addWidget(self.filter_in, 1)
        flt_row.addWidget(self.browser_filter)
        lay.addLayout(flt_row)

        self.analysis_tabs = QTabWidget()
        self.timeline_tbl = _make_table(
            ["Fecha/Hora UTC", "Tipo", "Navegador", "Dominio/Motor", "Resumen", "Etiqueta", "Detalle"]
        )
        self.visits_tbl = _make_table(
            ["Fecha/Hora UTC", "Navegador", "Usuario", "Dominio", "Título", "URL", "Visitas", "Transición"]
        )
        self.searches_tbl = _make_table(
            ["Fecha/Hora UTC", "Navegador", "Perfil", "Motor", "Consulta", "URL"]
        )
        self.downloads_tbl = _make_table(
            ["Fecha/Hora UTC", "Navegador", "Archivo", "Bytes", "Estado", "Riesgo", "URL", "Ruta Destino"]
        )
        self.cookies_tbl = _make_table(
            ["Host", "Nombre", "Categoría", "Navegador", "Secure", "HttpOnly", "Último Acceso UTC"]
        )
        self.domains_tbl = _make_table(
            ["Dominio", "Visitas", "URLs Únicas", "Descargas", "Primera Visita UTC", "Última Visita UTC"]
        )

        self.analysis_tabs.addTab(self.timeline_tbl, "Cronología Unificada")
        self.analysis_tabs.addTab(self.visits_tbl, "Historial de Navegación")
        self.analysis_tabs.addTab(self.searches_tbl, "Búsquedas")
        self.analysis_tabs.addTab(self.downloads_tbl, "Descargas")
        self.analysis_tabs.addTab(self.cookies_tbl, "Cookies")
        self.analysis_tabs.addTab(self.domains_tbl, "Sitios Más Visitados")

        lay.addWidget(self.analysis_tabs, 1)
        return w

    # ------------------------------------------------------------------
    # Etapa 5: Hallazgos y Conclusiones
    # ------------------------------------------------------------------
    def _build_stage5_findings(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(16, 14, 16, 14)

        hdr = QLabel("Etapa 5: Hallazgos Investigativos Relevantes y Conclusiones (Sección 5.5)")
        hdr.setStyleSheet("font-size: 16px; font-weight: 700;")
        c_lay.addWidget(hdr)

        self.findings_tbl = _make_table(
            ["ID", "Severidad", "Categoría", "Hallazgo", "Descripción", "Referencias de Evidencia"]
        )
        c_lay.addWidget(self.findings_tbl, 2)

        con_hdr = QLabel("Conclusiones Técnicas Generadas:")
        con_hdr.setStyleSheet("font-weight: 700; margin-top: 6px;")
        c_lay.addWidget(con_hdr)
        self.conclusions_box = QPlainTextEdit()
        self.conclusions_box.setReadOnly(True)
        self.conclusions_box.setFixedHeight(130)
        c_lay.addWidget(self.conclusions_box, 1)

        lay.addWidget(card)
        return w

    # ------------------------------------------------------------------
    # Etapa 6: Gráficos e Informe HTML / PDF
    # ------------------------------------------------------------------
    def _build_stage6_report(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)

        act_row = QHBoxLayout()
        hdr = QLabel("Etapa 6: Visualizaciones Gráficas e Informe Técnico Automático")
        hdr.setStyleSheet("font-size: 16px; font-weight: 700;")
        exp_html_btn = QPushButton("Exportar Informe HTML")
        exp_html_btn.setObjectName("PrimaryBtn")
        exp_html_btn.clicked.connect(self._on_export_html)
        exp_pdf_btn = QPushButton("Exportar Informe PDF")
        exp_pdf_btn.setObjectName("SuccessBtn")
        exp_pdf_btn.clicked.connect(self._on_export_pdf)
        act_row.addWidget(hdr)
        act_row.addStretch()
        act_row.addWidget(exp_html_btn)
        act_row.addWidget(exp_pdf_btn)
        lay.addLayout(act_row)

        self.report_tabs = QTabWidget()

        # Tab 1: Dashboard de 4 gráficos Matplotlib embebidos
        charts_scroll = QScrollArea()
        charts_scroll.setWidgetResizable(True)
        self.charts_container = QWidget()
        self.charts_grid = QGridLayout(self.charts_container)
        charts_scroll.setWidget(self.charts_container)
        self.report_tabs.addTab(charts_scroll, "Panel de Gráficos")

        # Tab 2: Vista previa HTML del informe técnico
        self.report_preview = QTextBrowser()
        self.report_preview.setOpenExternalLinks(False)
        self.report_tabs.addTab(self.report_preview, "Vista Previa del Informe (10 Secciones)")

        lay.addWidget(self.report_tabs, 1)
        return w

    # ------------------------------------------------------------------
    # Ejecución del Pipeline
    # ------------------------------------------------------------------
    def _start_analysis(self) -> None:
        case = self._current_case_info()
        errs = case_manager.validate_case(case)
        if errs:
            QMessageBox.warning(self, "Validación de Caso", "\n".join(errs))
            self._switch_stage(0)
            return

        if self.rb_adb.isChecked():
            mode = "android_adb"
            serial = self.adb_combo.currentData()
            if not serial:
                QMessageBox.warning(
                    self,
                    "ADB",
                    "No se detectó ningún dispositivo Android conectado por USB con depuración ADB.",
                )
                return
            source_path = None
        elif self.rb_image.isChecked():
            mode = "disk_image"
            serial = None
            raw = self.ev_path_in.text().strip()
            if not raw or not Path(raw).exists():
                QMessageBox.warning(self, "Evidencia", "Seleccione una imagen forense válida.")
                self._switch_stage(1)
                return
            source_path = Path(raw)
        else:
            mode = "profiles"
            serial = None
            raw = self.ev_path_in.text().strip()
            if not raw or not Path(raw).exists():
                QMessageBox.warning(self, "Evidencia", "Seleccione una carpeta de perfiles válida.")
                self._switch_stage(1)
                return
            source_path = Path(raw)

        watchwords = [w.strip() for w in self.watchwords_in.text().split(",") if w.strip()]
        self.run_btn.setEnabled(False)
        self.progress_bar.setValue(5)
        self.status_lbl.setText("Iniciando análisis forense automatizado...")

        self.worker = AnalysisWorker(
            case=case,
            source_mode=mode,
            source_path=source_path,
            work_dir=self.work_dir / "latest_run",
            adb_serial=serial,
            custom_watchwords=watchwords,
        )
        self.worker.progress.connect(self._on_worker_progress)
        self.worker.finished_ok.connect(self._on_worker_done)
        self.worker.failed.connect(self._on_worker_failed)
        self.worker.start()

    def _on_worker_progress(self, pct: int, msg: str) -> None:
        self.progress_bar.setValue(pct)
        self.status_lbl.setText(msg)

    def _on_worker_failed(self, err_msg: str) -> None:
        self.run_btn.setEnabled(True)
        self.progress_bar.setValue(0)
        self.status_lbl.setText(f"Error en análisis: {err_msg}")
        QMessageBox.critical(self, "Error en el Análisis Forense", err_msg)

    def _on_worker_done(self, res: AnalysisResult) -> None:
        self.run_btn.setEnabled(True)
        self.result = res
        self.progress_bar.setValue(100)
        self.status_lbl.setText(
            f"Análisis completado: {res.analytics.total_visits} visitas, "
            f"{res.analytics.total_searches} búsquedas, {res.analytics.total_downloads} descargas, "
            f"{len(res.findings)} hallazgos."
        )
        self._populate_all_views()
        self._switch_stage(3)

    def _populate_all_views(self) -> None:
        res = self.result
        if res is None:
            return
        ev = res.evidence
        lines = [
            f"Nombre de evidencia: {ev.evidence_name}",
            f"Ruta / Origen: {ev.evidence_path}",
            f"Tamaño: {ev.size_bytes:,} bytes",
            f"Sistema de archivos: {ev.filesystem_type}",
            f"Particiones: {ev.partition_layout}",
            f"Sistema operativo identificado: {ev.detected_os}",
            f"Usuarios encontrados: {', '.join(ev.users_found) or 'N/D'}",
            f"Navegadores encontrados: {', '.join(ev.browsers_found) or 'N/D'}",
            f"Info relevante: {ev.relevant_info}",
        ]
        if ev.android_info:
            ai = ev.android_info
            lines.extend(
                [
                    f"--- Android ADB ---",
                    f"Marca/Modelo: {ai.brand} {ai.model} | Serie: {ai.serial}",
                    f"Android: {ai.android_version} (SDK {ai.sdk_level}) | Dispositivo: {ai.device_name}",
                    f"Almacenamiento: {ai.storage_summary} | Adquisición: {ai.acquisition_time}",
                    f"Navegadores Android: {', '.join(ai.browser_apps) or 'N/D'}",
                ]
            )
        self.ev_meta_box.setPlainText("\n".join(lines))

        _populate_table(
            self.artifacts_tbl,
            [
                [
                    a.browser,
                    a.user_account,
                    a.profile_name,
                    a.artifact_type,
                    a.inode or "-",
                    f"{a.size_bytes:,}",
                    a.source_path,
                ]
                for a in ev.extracted_artifacts
            ],
        )

        _populate_table(
            self.hashes_tbl,
            [
                [
                    h.file_name,
                    h.role,
                    f"{h.size_bytes:,}",
                    h.md5,
                    h.sha1,
                    h.sha256,
                    "Verificado" if h.verified else "Discrepancia",
                    h.notes,
                ]
                for h in res.hashes
            ],
            tag_col=6,
        )

        self.kpi_labels["visits"].setText(str(res.analytics.total_visits))
        self.kpi_labels["domains"].setText(str(res.analytics.unique_domains))
        self.kpi_labels["searches"].setText(str(res.analytics.total_searches))
        self.kpi_labels["downloads"].setText(str(res.analytics.total_downloads))
        self.kpi_labels["cookies"].setText(str(res.analytics.total_cookies))

        self.browser_filter.blockSignals(True)
        self.browser_filter.clear()
        self.browser_filter.addItem("Todos los navegadores")
        for b in sorted({v.browser for v in res.visits} | {d.browser for d in res.downloads}):
            self.browser_filter.addItem(b)
        self.browser_filter.blockSignals(False)

        self._refresh_stage4_tables()

        _populate_table(
            self.findings_tbl,
            [
                [
                    f.finding_id,
                    f.severity,
                    f.category,
                    f.title,
                    f.description,
                    " ; ".join(f.evidence_refs[:3]),
                ]
                for f in res.findings
            ],
            tag_col=1,
            col_widths=[56, 78, 150, 210, 270],
        )
        self.conclusions_box.setPlainText("\n\n".join(f"• {c}" for c in res.conclusions))

        self._render_charts_stage()
        self.report_preview.setHtml(render_html_string(res))

    def _refresh_stage4_tables(self) -> None:
        res = self.result
        if res is None:
            return
        q = self.filter_in.text().strip().lower()
        bsel = self.browser_filter.currentText()
        all_b = bsel == "Todos los navegadores"

        tl_rows = [
            [e.timestamp_utc, e.event_type, e.browser, e.domain, e.summary, e.risk_tag, e.detail]
            for e in res.timeline
            if (all_b or e.browser == bsel)
            and (
                not q
                or q in e.summary.lower()
                or q in e.detail.lower()
                or q in e.domain.lower()
            )
        ]
        _populate_table(self.timeline_tbl, tl_rows, tag_col=5)

        v_rows = [
            [v.timestamp_utc, v.browser, v.user_account, v.domain, v.title, v.url, str(v.visit_count), v.transition_type]
            for v in res.visits
            if (all_b or v.browser == bsel)
            and (not q or q in v.url.lower() or q in v.title.lower() or q in v.domain.lower())
        ]
        _populate_table(self.visits_tbl, v_rows)

        s_rows = [
            [s.timestamp_utc, s.browser, s.profile, s.engine, s.query, s.url]
            for s in res.searches
            if (all_b or s.browser == bsel)
            and (not q or q in s.query.lower() or q in s.engine.lower() or q in s.url.lower())
        ]
        _populate_table(self.searches_tbl, s_rows)

        d_rows = [
            [
                d.timestamp_utc,
                d.browser,
                d.file_name,
                f"{d.total_bytes:,}",
                d.state,
                d.danger_level,
                d.url,
                d.target_path,
            ]
            for d in res.downloads
            if (all_b or d.browser == bsel)
            and (not q or q in d.file_name.lower() or q in d.url.lower() or q in d.target_path.lower())
        ]
        _populate_table(self.downloads_tbl, d_rows, tag_col=5)

        c_rows = [
            [c.host, c.name, c.category, c.browser, str(c.is_secure), str(c.is_http_only), c.last_access_utc]
            for c in res.cookies
            if (all_b or c.browser == bsel)
            and (not q or q in c.host.lower() or q in c.name.lower() or q in c.category.lower())
        ]
        _populate_table(self.cookies_tbl, c_rows)

        dom_rows = [
            [
                d.domain,
                str(d.visit_count),
                str(d.unique_urls),
                str(d.downloads_count),
                d.first_seen_utc,
                d.last_seen_utc,
            ]
            for d in res.analytics.top_domains
            if not q or q in d.domain.lower()
        ]
        _populate_table(self.domains_tbl, dom_rows)

    def _render_charts_stage(self) -> None:
        while self.charts_grid.count():
            item = self.charts_grid.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        if self.result is None:
            return
        self.charts_grid.setSpacing(10)
        self.charts_grid.setContentsMargins(6, 6, 6, 6)
        figs = [
            create_top_domains_figure(self.result, dark=self.dark_mode),
            create_hourly_figure(self.result, dark=self.dark_mode),
            create_daily_timeline_figure(self.result, dark=self.dark_mode),
            create_browsers_and_findings_figure(self.result, dark=self.dark_mode),
        ]
        positions = [(0, 0), (0, 1), (1, 0), (1, 1)]
        for fig, (r, c) in zip(figs, positions):
            fig.set_size_inches(4.9, 3.0)
            fig.tight_layout(pad=1.0)
            canvas = FigureCanvasQTAgg(fig)
            canvas.setMinimumSize(440, 275)
            self.charts_grid.addWidget(canvas, r, c)

    def _on_export_html(self) -> None:
        if self.result is None:
            QMessageBox.information(self, "Informe", "Ejecute primero un análisis forense.")
            return
        default_name = f"Informe_{self.result.case.case_number}.html"
        out, _ = QFileDialog.getSaveFileName(self, "Exportar Informe HTML", default_name, "HTML (*.html)")
        if out:
            saved = export_html_report(self.result, Path(out))
            self.status_lbl.setText(f"Informe HTML guardado: {saved}")
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(saved)))

    def _on_export_pdf(self) -> None:
        if self.result is None:
            QMessageBox.information(self, "Informe", "Ejecute primero un análisis forense.")
            return
        default_name = f"Informe_{self.result.case.case_number}.pdf"
        out, _ = QFileDialog.getSaveFileName(self, "Exportar Informe PDF", default_name, "PDF (*.pdf)")
        if out:
            saved = export_pdf_report(self.result, Path(out))
            self.status_lbl.setText(f"Informe PDF guardado: {saved}")
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(saved)))

"""Hojas de estilo Qt6 (tema oscuro forense profesional y tema claro)."""

from __future__ import annotations

DARK_QSS = """
QMainWindow, QWidget {
    background-color: #0f141f;
    color: #e2e8f0;
    font-family: "Segoe UI", "Inter", "Cantarell", sans-serif;
    font-size: 13px;
}
QFrame#TopBar, QFrame#Sidebar {
    background-color: #161d2d;
    border: 1px solid #263147;
}
QFrame#Card {
    background-color: #161d2d;
    border: 1px solid #263147;
    border-radius: 8px;
}
QFrame#KpiCard {
    background-color: #1b2437;
    border: 1px solid #2e3c57;
    border-radius: 8px;
}
QLabel, QCheckBox, QRadioButton {
    background-color: transparent;
}
QScrollArea {
    background-color: transparent;
    border: none;
}
QPushButton {
    background-color: #1f2a40;
    color: #e2e8f0;
    border: 1px solid #334361;
    border-radius: 6px;
    padding: 7px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #273552;
    border-color: #3b82f6;
}
QPushButton:disabled {
    background-color: #161c29;
    color: #64748b;
    border-color: #20293a;
}
QPushButton#PrimaryBtn {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #3b82f6;
}
QPushButton#PrimaryBtn:hover {
    background-color: #1d4ed8;
}
QPushButton#SuccessBtn {
    background-color: #059669;
    color: #ffffff;
    border: 1px solid #10b981;
}
QPushButton#SuccessBtn:hover {
    background-color: #047857;
}
QPushButton#NavBtn {
    text-align: left;
    padding: 10px 12px;
    border-radius: 6px;
    background-color: transparent;
    border: 1px solid transparent;
    color: #cbd5e1;
}
QPushButton#NavBtn:hover {
    background-color: #1e293b;
}
QPushButton#NavBtn[active="true"] {
    background-color: #1d4ed8;
    color: #ffffff;
    border: 1px solid #60a5fa;
}
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox {
    background-color: #0b0f18;
    color: #f1f5f9;
    border: 1px solid #334155;
    border-radius: 5px;
    padding: 6px 8px;
}
QLineEdit:focus, QTextEdit:focus, QComboBox:focus {
    border-color: #3b82f6;
}
QTableWidget {
    background-color: #111827;
    alternate-background-color: #161f32;
    gridline-color: #243047;
    color: #e2e8f0;
    border: 1px solid #263147;
    border-radius: 6px;
    selection-background-color: #1d4ed8;
}
QHeaderView::section {
    background-color: #1e293b;
    color: #f8fafc;
    padding: 6px 8px;
    border: none;
    border-right: 1px solid #334155;
    border-bottom: 1px solid #334155;
    font-weight: 700;
}
QTabWidget::pane {
    border: 1px solid #263147;
    border-radius: 6px;
    background-color: #111827;
}
QTabBar::tab {
    background-color: #161d2d;
    color: #94a3b8;
    padding: 8px 14px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 3px;
}
QTabBar::tab:selected {
    background-color: #2563eb;
    color: #ffffff;
    font-weight: 700;
}
QProgressBar {
    background-color: #0b0f18;
    border: 1px solid #334155;
    border-radius: 5px;
    text-align: center;
    color: #f8fafc;
    height: 18px;
}
QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 4px;
}
"""

LIGHT_QSS = """
QMainWindow, QWidget {
    background-color: #f1f5f9;
    color: #0f172a;
    font-family: "Segoe UI", "Inter", "Cantarell", sans-serif;
    font-size: 13px;
}
QFrame#TopBar, QFrame#Sidebar {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
}
QFrame#Card {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
}
QFrame#KpiCard {
    background-color: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
}
QLabel, QCheckBox, QRadioButton {
    background-color: transparent;
}
QScrollArea {
    background-color: transparent;
    border: none;
}
QPushButton {
    background-color: #e2e8f0;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 7px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #cbd5e1;
    border-color: #2563eb;
}
QPushButton#PrimaryBtn {
    background-color: #1d4ed8;
    color: #ffffff;
    border: 1px solid #1e40af;
}
QPushButton#PrimaryBtn:hover {
    background-color: #1e40af;
}
QPushButton#SuccessBtn {
    background-color: #059669;
    color: #ffffff;
    border: 1px solid #047857;
}
QPushButton#NavBtn {
    text-align: left;
    padding: 10px 12px;
    border-radius: 6px;
    background-color: transparent;
    border: 1px solid transparent;
    color: #334155;
}
QPushButton#NavBtn:hover {
    background-color: #e2e8f0;
}
QPushButton#NavBtn[active="true"] {
    background-color: #1d4ed8;
    color: #ffffff;
}
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    padding: 6px 8px;
}
QTableWidget {
    background-color: #ffffff;
    alternate-background-color: #f8fafc;
    gridline-color: #e2e8f0;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #e2e8f0;
    color: #0f172a;
    padding: 6px 8px;
    border: none;
    border-right: 1px solid #cbd5e1;
    font-weight: 700;
}
QTabWidget::pane {
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    background-color: #ffffff;
}
QTabBar::tab {
    background-color: #e2e8f0;
    color: #475569;
    padding: 8px 14px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 3px;
}
QTabBar::tab:selected {
    background-color: #1d4ed8;
    color: #ffffff;
    font-weight: 700;
}
QProgressBar {
    background-color: #e2e8f0;
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    text-align: center;
    height: 18px;
}
QProgressBar::chunk {
    background-color: #1d4ed8;
    border-radius: 4px;
}
"""

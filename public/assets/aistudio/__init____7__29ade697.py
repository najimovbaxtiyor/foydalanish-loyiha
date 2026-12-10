"""Integrex (FIM) 9 ta asosiy ekran ro‘yxati va sahifa quruvchilari."""
from __future__ import annotations

from fim_app.ui.pages.dashboard_monitor import build_dashboard_page, build_monitor_page
from fim_app.ui.pages.files_events import build_events_page, build_files_page
from fim_app.ui.pages.reports_settings_about import (
    build_about_page,
    build_reports_page,
    build_settings_page,
)
from fim_app.ui.pages.security_backup import build_backup_page, build_security_page

NAV_ITEMS: tuple[tuple[str, str, str, str], ...] = (
    ("dashboard", "ASOSIY BO‘LIMLAR", "▦", "Boshqaruv paneli"),
    ("monitor", "ASOSIY BO‘LIMLAR", "◉", "Real vaqt monitoringi"),
    ("files", "ASOSIY BO‘LIMLAR", "▤", "Fayllar va papkalar"),
    ("events", "ASOSIY BO‘LIMLAR", "◷", "Hodisalar jurnali"),
    ("security", "HIMOYA VA ZAXIRA", "⬡", "Xavfsizlik markazi"),
    ("backup", "HIMOYA VA ZAXIRA", "▣", "Zaxira nusxalari"),
    ("reports", "HIMOYA VA ZAXIRA", "▥", "Hisobotlar"),
    ("settings", "TIZIM", "⚙", "Sozlamalar"),
    ("about", "TIZIM", "ⓘ", "Dastur haqida"),
)

__all__ = [
    "NAV_ITEMS",
    "build_dashboard_page",
    "build_monitor_page",
    "build_files_page",
    "build_events_page",
    "build_security_page",
    "build_backup_page",
    "build_reports_page",
    "build_settings_page",
    "build_about_page",
]

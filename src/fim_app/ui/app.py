"""Integrex (FIM) — 9 ta asosiy ekranni birlashtiruvchi Tkinter/ttk desktop ilovasi."""
from __future__ import annotations

import getpass
import os
import socket
import sqlite3
import threading
import time
import tkinter as tk
from collections import Counter, OrderedDict
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from fim_app.background import (
    FILES_SCOPE_SENTINEL,
    WORKER_LOG,
    _read_tail_lines,
    background_worker_status,
    last_worker_error_line,
    start_background_worker,
    stop_background_worker,
)
from fim_app.config.preferences import (
    AppPreferences,
    load_preferences,
    save_preferences,
)
from fim_app.config.settings import APP_VERSION
from fim_app.core.alerts import AlertManager
from fim_app.core.backups import BackupStore, matching_baseline_paths
from fim_app.core.hash_engine import calculate_sha256, has_reparse_component
from fim_app.core.monitor import FileMonitor
from fim_app.core.risk import classify_event_risk
from fim_app.core.scanner import (
    IntegrityFinding,
    record_comparison_events,
    scan_directory_detailed,
    scan_files_detailed,
    verify_integrity_against_baseline,
)
from fim_app.reports.exporter import ReportExporter
from fim_app.security.scheduler import install_logon_task, remove_logon_task
from fim_app.security.windows import (
    check_directory_access,
    check_targets_access,
    is_windows_admin,
    protected_path_warning,
)
from fim_app.storage.database import Database
from fim_app.ui.pages import (
    NAV_ITEMS,
    build_about_page,
    build_backup_page,
    build_dashboard_page,
    build_events_page,
    build_files_page,
    build_monitor_page,
    build_reports_page,
    build_security_page,
    build_settings_page,
)
from fim_app.ui.theme import (
    Palette,
    configure_styles,
    enable_windows_dpi_awareness,
    register_scrollable_canvas,
)


def _format_size(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{int(num_bytes)} B"


class FIMDashboard:
    BG = Palette.BG
    PANEL = Palette.PANEL
    PANEL_ALT = Palette.PANEL_ALT
    BORDER = Palette.BORDER
    TEXT = Palette.TEXT
    MUTED = Palette.MUTED
    ACCENT = Palette.ACCENT
    RED = Palette.RED

    def __init__(self, database: Database) -> None:
        self.database = database
        self.preferences_path = self.database.database_path.parent / "ui_settings.json"
        self.preferences: AppPreferences = load_preferences(self.preferences_path)
        enable_windows_dpi_awareness()
        self.root = tk.Tk()
        self.root.title("Integrex (FIM) — Fayl yaxlitligi nazorati")
        screen_w = max(800, int(self.root.winfo_screenwidth() or 1366))
        screen_h = max(600, int(self.root.winfo_screenheight() or 768))
        target_w = min(1400, max(940, int(screen_w * 0.90)))
        target_h = min(900, max(620, int(screen_h * 0.88)))
        min_w = min(940, max(760, int(screen_w * 0.68)))
        min_h = min(620, max(500, int(screen_h * 0.70)))
        pos_x = max(0, (screen_w - target_w) // 2)
        pos_y = max(0, (screen_h - target_h) // 2)
        self.root.geometry(f"{target_w}x{target_h}+{pos_x}+{pos_y}")
        self.root.minsize(min_w, min_h)
        self.root.configure(bg=self.BG)

        self.folder = tk.StringVar(value="")
        self.status = tk.StringVar(value="Tayyor — kuzatish uchun fayl yoki jild tanlang")
        self._selection_mode: str = "folder"
        self._selected_files: list[str] = []
        self._selection_display: str = ""
        self.monitor: FileMonitor | None = None
        self.alert_manager = AlertManager(cooldown_seconds=self.preferences.alert_cooldown_seconds)
        self.backup_store = BackupStore(self.database.database_path.parent / "backups")
        self._event_rows: dict[int, dict[str, object]] = {}
        self._baseline_rows_cache: list[dict[str, object]] = []
        self._last_files_comparison: dict[str, tuple[str, str]] | None = None
        self._last_files_findings: list[IntegrityFinding] | None = None
        self._last_files_diff_count: int | None = None
        self._active_alert: tk.Toplevel | None = None
        self._closing = False
        self._poll_after_id: str | None = None
        self._pending_after_ids: set[str] = set()
        self.background_status = tk.StringVar(value="Fon kuzatuvi: tekshirilmoqda")
        self._background_was_active = False
        self._background_stop_requested = False
        self._background_failure_reported = False
        self._background_start_requested_at: float | None = None
        self._local_monitor_failure_reported = False
        self._handled_event_ids: OrderedDict[int, None] = OrderedDict()
        self._last_seen_event_id: int = 0
        self._last_seen_event_anchor: str | None = None
        self._last_event_guard_stat: tuple[bool, int, int] | None = None
        self._last_event_storage_stat: tuple[tuple[bool, int, int], ...] | None = None
        self._event_sync_initialized: bool = False
        self._poll_journal_tamper_reported: bool = False

        self.screens: dict[str, tk.Frame] = {}
        self._nav_buttons: dict[str, tuple[tk.Frame, tk.Frame, tk.Label, tk.Label]] = {}
        self._current_screen = "dashboard"

        configure_styles(self.root)
        self._build_layout()
        self._bind_shortcuts()
        self._restore_baseline_selection_state()
        self._refresh_all_views()
        self._initialize_event_watermark()
        self.show_screen("dashboard")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_after_id = self._safe_after(1200, self._poll_background_status)

    def _safe_after(self, delay_ms: int, callback) -> str | None:
        if self._closing:
            return None
        holder: dict[str, str | None] = {"id": None}

        def _guarded() -> None:
            scheduled_id = holder["id"]
            if scheduled_id is not None:
                self._pending_after_ids.discard(scheduled_id)
            if self._closing:
                return
            try:
                if not self.root.winfo_exists():
                    return
            except tk.TclError:
                return
            callback()

        try:
            if not self.root.winfo_exists():
                return None
            after_id = self.root.after(delay_ms, _guarded)
            holder["id"] = after_id
            self._pending_after_ids.add(after_id)
            return after_id
        except (tk.TclError, RuntimeError):
            return None

    def _build_layout(self) -> None:
        shell = tk.Frame(self.root, bg=self.BG)
        shell.pack(fill="both", expand=True, padx=14, pady=12)

        # Top header bar
        header = tk.Frame(shell, bg=self.BG)
        header.pack(fill="x", pady=(0, 10))
        brand = tk.Frame(header, bg=self.BG)
        brand.pack(side="left", fill="y")
        mark = tk.Frame(brand, bg="#123b38", width=40, height=40)
        mark.pack(side="left", padx=(0, 10))
        mark.pack_propagate(False)
        tk.Label(mark, text="I", bg="#123b38", fg=self.ACCENT, font=("Segoe UI Semibold", 20)).pack(expand=True)
        name_block = tk.Frame(brand, bg=self.BG)
        name_block.pack(side="left", anchor="w")
        tk.Label(
            name_block, text="INTEGRIX  ·  FAYL YAXLITLIGI NAZORATI", bg=self.BG, fg=self.TEXT,
            font=("Segoe UI Semibold", 15),
        ).pack(anchor="w")
        tk.Label(
            name_block, text=f"SHA-256 · HMAC-SHA256 · Windows DPAPI · v{APP_VERSION}",
            bg=self.BG, fg=self.MUTED, font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(1, 0))

        top_right = tk.Frame(header, bg=self.BG)
        top_right.pack(side="right", anchor="center")
        env_text = "●  WINDOWS MUHITI" if os.name == "nt" else "●  ISH MUHITI"
        tk.Label(top_right, text=env_text, bg=self.BG, fg=self.ACCENT, font=("Segoe UI Semibold", 9)).pack(side="right", padx=(10, 0))
        tk.Label(
            top_right, text="MAHALLIY HIMOYA", bg=self.PANEL_ALT, fg=self.MUTED,
            padx=10, pady=5, font=("Segoe UI Semibold", 8),
        ).pack(side="right")

        help_area = tk.Frame(top_right, bg=self.BG)
        help_area.pack(side="right", padx=(0, 8))
        help_circle = tk.Canvas(
            help_area, width=34, height=34, bg=self.BG,
            highlightthickness=0, cursor="hand2", takefocus=True,
        )
        help_circle.pack(side="left")
        help_shape = help_circle.create_oval(2, 2, 32, 32, fill=self.PANEL_ALT, outline=self.BORDER, width=1)
        help_circle.create_text(17, 16, text="?", fill=self.ACCENT, font=("Segoe UI Semibold", 14))
        help_circle.bind("<Button-1>", lambda _event: self._show_help())
        help_circle.bind("<Return>", lambda _event: self._show_help())
        help_circle.bind("<space>", lambda _event: self._show_help())
        help_circle.bind("<Enter>", lambda _event: help_circle.itemconfigure(help_shape, fill="#1d344b"))
        help_circle.bind("<Leave>", lambda _event: help_circle.itemconfigure(help_shape, fill=self.PANEL_ALT))
        tk.Label(help_area, text="Yordam · F1", bg=self.BG, fg=self.MUTED, font=("Segoe UI", 8)).pack(side="left", padx=(4, 0))

        # Main split: adaptive sidebar + responsive screen container
        workspace = tk.Frame(
            shell, bg=self.BG, highlightbackground=self.BORDER, highlightthickness=1,
        )
        workspace.pack(fill="both", expand=True)
        workspace.grid_columnconfigure(0, weight=0, minsize=222)
        workspace.grid_columnconfigure(1, weight=1)
        workspace.grid_rowconfigure(0, weight=1)

        sidebar = tk.Frame(workspace, bg=Palette.SIDEBAR, width=222)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(0, weight=1)
        sidebar.grid_columnconfigure(0, weight=1)

        nav_canvas = tk.Canvas(sidebar, bg=Palette.SIDEBAR, highlightthickness=0, bd=0)
        nav_scroll = ttk.Scrollbar(sidebar, orient="vertical", command=nav_canvas.yview)
        nav_canvas.configure(yscrollcommand=nav_scroll.set)
        nav_canvas.grid(row=0, column=0, sticky="nsew")
        nav_scroll.grid(row=0, column=1, sticky="ns")
        nav_scroll.grid_remove()

        nav_inner = tk.Frame(nav_canvas, bg=Palette.SIDEBAR)
        nav_win = nav_canvas.create_window((0, 0), window=nav_inner, anchor="nw")

        def _sync_nav(_event=None) -> None:
            nw = max(nav_canvas.winfo_width(), 1)
            nh = max(nav_canvas.winfo_height(), 1)
            req = max(nav_inner.winfo_reqheight(), 1)
            nav_canvas.itemconfigure(nav_win, width=nw, height=max(nh, req))
            nav_canvas.configure(scrollregion=(0, 0, nw, max(nh, req)))
            if req > nh + 2:
                nav_scroll.grid()
            else:
                nav_scroll.grid_remove()

        nav_canvas.bind("<Configure>", _sync_nav)
        nav_inner.bind("<Configure>", _sync_nav)
        register_scrollable_canvas(nav_canvas, nav_inner)

        tk.Frame(workspace, bg=self.BORDER, width=1).grid(row=0, column=0, sticky="nse")

        nav_pad = tk.Frame(nav_inner, bg=Palette.SIDEBAR)
        nav_pad.pack(fill="both", expand=True, padx=8, pady=10)

        tk.Label(
            nav_pad, text="INTEGRIX NAVIGATSIYASI", bg=Palette.SIDEBAR, fg=Palette.DIM,
            font=("Segoe UI Semibold", 8),
        ).pack(anchor="w", padx=8, pady=(2, 6))

        current_group = None
        for index, (key, group, icon, label) in enumerate(NAV_ITEMS, start=1):
            if group != current_group:
                current_group = group
                tk.Label(
                    nav_pad, text=group, bg=Palette.SIDEBAR, fg=Palette.DIM,
                    font=("Segoe UI Semibold", 8),
                ).pack(anchor="w", padx=8, pady=(8, 3))
            btn_row = tk.Frame(nav_pad, bg=Palette.SIDEBAR, cursor="hand2")
            btn_row.pack(fill="x", pady=1)
            bar = tk.Frame(btn_row, bg=Palette.SIDEBAR, width=3)
            bar.pack(side="left", fill="y")
            ico_lbl = tk.Label(
                btn_row, text=icon, bg=Palette.SIDEBAR, fg=self.MUTED,
                width=2, font=("Segoe UI", 10),
            )
            ico_lbl.pack(side="left", padx=(6, 4), pady=7)
            txt_lbl = tk.Label(
                btn_row, text=f"{index}. {label}", bg=Palette.SIDEBAR, fg=self.TEXT,
                font=("Segoe UI Semibold", 9), anchor="w",
            )
            txt_lbl.pack(side="left", fill="x", expand=True, pady=7, padx=(0, 6))
            for widget in (btn_row, bar, ico_lbl, txt_lbl):
                widget.bind("<Button-1>", lambda _e, target=key: self.show_screen(target))
                widget.bind("<Enter>", lambda _e, target=key: self._on_nav_hover(target, True))
                widget.bind("<Leave>", lambda _e, target=key: self._on_nav_hover(target, False))
            self._nav_buttons[key] = (btn_row, bar, ico_lbl, txt_lbl)

        side_info = tk.Frame(
            nav_pad, bg=Palette.PANEL, highlightbackground=self.BORDER, highlightthickness=1,
        )
        side_info.pack(side="bottom", fill="x", pady=(10, 0))
        tk.Label(
            side_info, text="Tezkor o‘tish: Alt+1..9", bg=Palette.PANEL, fg=self.ACCENT,
            font=("Segoe UI Semibold", 8),
        ).pack(anchor="w", padx=8, pady=(6, 2))
        tk.Label(
            side_info,
            text=f"Saqlash jildi:\n{self.database.database_path.parent}",
            bg=Palette.PANEL, fg=self.MUTED, font=("Segoe UI", 8),
            justify="left", wraplength=184,
        ).pack(anchor="w", padx=8, pady=(0, 6))

        self.page_container = tk.Frame(workspace, bg=self.BG)
        self.page_container.grid(row=0, column=1, sticky="nsew", padx=14, pady=12)
        self.page_container.grid_rowconfigure(0, weight=1)
        self.page_container.grid_columnconfigure(0, weight=1)

        builders = {
            "dashboard": build_dashboard_page,
            "monitor": build_monitor_page,
            "files": build_files_page,
            "events": build_events_page,
            "security": build_security_page,
            "backup": build_backup_page,
            "reports": build_reports_page,
            "settings": build_settings_page,
            "about": build_about_page,
        }
        for key, _group, _icon, _label in NAV_ITEMS:
            frame = tk.Frame(self.page_container, bg=self.BG)
            frame.grid(row=0, column=0, sticky="nsew")
            builders[key](self, frame)
            self.screens[key] = frame

        # Bottom status strip
        footer = tk.Frame(shell, bg=self.BG)
        footer.pack(fill="x", pady=(8, 0))
        self.status_dot = tk.Label(footer, text="●", bg=self.BG, fg=self.ACCENT, font=("Segoe UI", 9))
        self.status_dot.pack(side="left", padx=(1, 6))
        status_lbl = tk.Label(
            footer, textvariable=self.status, bg=self.BG, fg=self.MUTED,
            font=("Segoe UI", 9), anchor="w",
        )
        status_lbl.pack(side="left", fill="x", expand=True)
        self.background_status_label = tk.Label(
            footer, textvariable=self.background_status, bg=self.BG, fg=self.MUTED, font=("Segoe UI", 8),
        )
        self.background_status_label.pack(side="left", padx=(12, 12))
        tk.Label(
            footer, text=f"INTEGRIX · v{APP_VERSION}",
            bg=self.BG, fg=Palette.DIM, font=("Segoe UI Semibold", 8),
        ).pack(side="right")

    def _bind_shortcuts(self) -> None:
        self.root.bind("<F1>", lambda _event: self._show_help())
        self.root.bind("<F2>", lambda _event: self._scan_baseline())
        self.root.bind("<F5>", lambda _event: self._refresh_all_views())
        self.root.bind("<F6>", lambda _event: self._start_monitor())
        self.root.bind("<Shift-F6>", lambda _event: self._stop_monitor())
        self.root.bind("<F7>", lambda _event: self._start_background())
        self.root.bind("<Shift-F7>", lambda _event: self._stop_background())
        self.root.bind("<F8>", lambda _event: self._verify_integrity())
        self.root.bind("<F9>", lambda _event: self._verify_secure_backup())
        self.root.bind("<Control-f>", self._focus_search_shortcut)
        self.root.bind("<Control-l>", self._focus_search_shortcut)
        self.root.bind("<Control-a>", self._select_all_search)
        self.root.bind("<Control-e>", lambda _event: self._export())
        self.root.bind("<Control-r>", lambda event: self._shortcut_if_not_typing(event, self._restore_selected_event))
        self.root.bind("<Control-c>", self._copy_path_shortcut)
        self.root.bind("<Control-Shift-C>", self._copy_hash_shortcut)
        self.root.bind("<Control-Shift-S>", lambda event: self._shortcut_if_not_typing(event, self._scan_baseline))
        self.root.bind("<Control-Shift-B>", lambda event: self._shortcut_if_not_typing(event, self._export_secure_backup))
        self.root.bind("<Escape>", lambda _event: self._clear_event_filters())
        for index, (key, _group, _icon, _label) in enumerate(NAV_ITEMS, start=1):
            self.root.bind(f"<Alt-Key-{index}>", lambda _event, target=key: self.show_screen(target))

    def _on_nav_hover(self, target: str, entering: bool) -> None:
        if target == self._current_screen:
            return
        btn_row, bar, ico_lbl, txt_lbl = self._nav_buttons[target]
        bg = "#162439" if entering else Palette.SIDEBAR
        for w in (btn_row, bar, ico_lbl, txt_lbl):
            w.configure(bg=bg)

    def show_screen(self, screen_key: str) -> None:
        if screen_key not in self.screens:
            return
        self._current_screen = screen_key
        self.screens[screen_key].tkraise()
        for key, (btn_row, bar, ico_lbl, txt_lbl) in self._nav_buttons.items():
            active = key == screen_key
            bg = "#1d314d" if active else Palette.SIDEBAR
            fg = "#ffffff" if active else self.TEXT
            ico_fg = self.ACCENT if active else self.MUTED
            bar_bg = self.ACCENT if active else Palette.SIDEBAR
            btn_row.configure(bg=bg)
            bar.configure(bg=bar_bg)
            ico_lbl.configure(bg=bg, fg=ico_fg)
            txt_lbl.configure(bg=bg, fg=fg)

        refresh_map = {
            "dashboard": self._update_metrics,
            "monitor": self._refresh_monitor_page,
            "files": lambda: self._refresh_files_page(preserve_comparison=True),
            "events": self._refresh_events,
            "security": self._refresh_security_page,
            "backup": self._refresh_backup_page,
            "reports": self._refresh_reports_page,
            "settings": self._refresh_settings_page,
        }
        fn = refresh_map.get(screen_key)
        if fn is not None:
            fn()

    def _refresh_all_views(self) -> None:
        self._refresh_events()
        self._update_metrics()
        self._refresh_monitor_page(refresh_feed=False)
        self._refresh_files_page()
        self._refresh_security_page()
        self._refresh_backup_page()
        self._refresh_reports_page()
        self._refresh_settings_page()

    def _focus_search_shortcut(self, _event=None) -> str:
        self.show_screen("events")
        self.search_entry.focus_set()
        return "break"

    @staticmethod
    def _event_label(event_type: str) -> str:
        labels = {
            "CREATED": "Yangi fayl yaratildi",
            "MODIFIED": "Fayl o‘zgartirildi",
            "DELETED": "Fayl o‘chirildi",
            "MOVED": "Fayl joyi o‘zgartirildi",
            "DIRECTORY_DELETED": "Ichki jild o‘chirildi",
            "DIRECTORY_MOVED": "Jild joyi o‘zgartirildi",
            "RESTORED": "Fayl qayta tiklandi",
            "BACKUP_EXPORTED": "Himoyalangan zaxira arxivi saqlandi",
            "BACKUP_VERIFIED": "Himoyalangan zaxira arxivi tekshirildi",
            "BASELINE_CREATED": "Etalon yaratildi",
            "MONITOR_STARTED": "Oyna kuzatuvi boshlandi",
            "MONITOR_STOPPED": "Oyna kuzatuvi to‘xtatildi",
            "BACKGROUND_START_REQUESTED": "Fon kuzatuvini boshlash so‘raldi",
            "BACKGROUND_STARTED": "Fon kuzatuvi boshlandi",
            "BACKGROUND_STOPPED": "Fon kuzatuvi to‘xtatildi",
            "BACKGROUND_STOP_REQUESTED": "Fon kuzatuvini to‘xtatish so‘raldi",
            "AUTOSTART_ENABLED": "Avtomatik boshlash yoqildi",
            "AUTOSTART_DISABLED": "Avtomatik boshlash o‘chirildi",
            "ERROR": "Dastur xatoligi",
            "RETRY": "Qayta urinish",
            "MOVED_PENDING": "Ko‘chirish tekshirilmoqda",
            "SECURITY_ERROR": "Xavfsizlik qoidasi buzildi",
            "BASELINE_TAMPERED": "Etalon ma’lumotlari buzilgan",
            "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
            "DATABASE_TAMPERED": "Ma’lumotlar bazasi o‘zgartirilgan",
            "EVENT_GUARD_ERROR": "Jurnal himoyasi xatoligi",
            "UNKNOWN": "Noma’lum hodisa",
        }
        return labels.get(str(event_type or "UNKNOWN").upper(), "BOSHQA HODISA")

    @staticmethod
    def _risk_label(risk: str) -> str:
        return {"KRITIK": "JIDDIY", "O'RTA": "O‘RTA", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk)

    @staticmethod
    def _operator_context() -> str:
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USERNAME") or "noma’lum"
        try:
            host = socket.gethostname()
        except OSError:
            host = "noma’lum"
        user = str(user).replace("\n", " ").replace("\r", " ")[:128]
        host = str(host).replace("\n", " ").replace("\r", " ")[:128]
        return f"Foydalanuvchi={user}; kompyuter={host}; PID={os.getpid()}"

    def _ensure_event_sync_state(self) -> None:
        if not hasattr(self, "_handled_event_ids"):
            self._handled_event_ids = OrderedDict()
        if not hasattr(self, "_last_seen_event_id"):
            self._last_seen_event_id = 0
        if not hasattr(self, "_last_seen_event_anchor"):
            self._last_seen_event_anchor = None
        if not hasattr(self, "_last_event_guard_stat"):
            self._last_event_guard_stat = None
        if not hasattr(self, "_last_event_storage_stat"):
            self._last_event_storage_stat = None
        if not hasattr(self, "_event_sync_initialized"):
            self._event_sync_initialized = False
        if not hasattr(self, "_poll_journal_tamper_reported"):
            self._poll_journal_tamper_reported = False
        if not hasattr(self, "alert_manager"):
            cooldown = getattr(getattr(self, "preferences", None), "alert_cooldown_seconds", 30.0)
            self.alert_manager = AlertManager(cooldown_seconds=cooldown)

    def _remember_handled_event_id(self, event_id: Any) -> int | None:
        if event_id is None:
            return None
        try:
            numeric_id = int(event_id)
        except (TypeError, ValueError):
            return None
        if numeric_id <= 0:
            return None
        self._ensure_event_sync_state()
        self._handled_event_ids[numeric_id] = None
        self._handled_event_ids.move_to_end(numeric_id)
        while len(self._handled_event_ids) > 4096:
            self._handled_event_ids.popitem(last=False)
        return numeric_id

    def _mark_local_event_written(self, event_id: Any) -> None:
        self._ensure_event_sync_state()
        numeric_id = self._remember_handled_event_id(event_id)
        if numeric_id is None:
            return
        if numeric_id == self._last_seen_event_id + 1:
            self._last_seen_event_id = numeric_id
            if hasattr(self.database, "get_event_poll_hint"):
                try:
                    max_id, anchor, guard_stat, storage_stat = self.database.get_event_poll_hint(timeout=0.25)
                    if max_id == numeric_id:
                        self._last_seen_event_anchor = anchor
                        self._last_event_guard_stat = guard_stat
                        self._last_event_storage_stat = storage_stat
                        self._event_sync_initialized = True
                except (sqlite3.Error, OSError, PermissionError, ValueError):
                    pass

    def _initialize_event_watermark(self) -> None:
        self._ensure_event_sync_state()
        if not hasattr(self.database, "get_event_poll_hint"):
            return
        try:
            max_id, anchor, guard_stat, storage_stat = self.database.get_event_poll_hint(timeout=0.5)
        except (sqlite3.Error, OSError, PermissionError, ValueError):
            return
        self._last_seen_event_id = max(int(max_id), max(getattr(self, "_event_rows", {}).keys(), default=0))
        self._last_seen_event_anchor = anchor
        self._last_event_guard_stat = guard_stat
        self._last_event_storage_stat = storage_stat
        self._event_sync_initialized = True

    def _record_ui_action(self, event_type: str, path: str, details: str) -> None:
        try:
            event_id = self.database.add_event(
                event_type, path, details=f"{details}; {self._operator_context()}"
            )
            self._mark_local_event_written(event_id)
            self._refresh_all_views()
        except Exception as exc:
            self.status.set(f"Amal bajarildi, ammo nazorat jurnaliga yozilmadi: {exc}")
            messagebox.showwarning(
                "Nazorat jurnaliga yozilmadi",
                f"Amal bajarildi, lekin uning qaydi saqlanmadi. Jurnal yaxlitligini tekshiring.\n\n{exc}",
                parent=self.root,
            )

    def _confirm_target_switch_if_monitoring(self) -> bool:
        if self.monitor is not None:
            if not messagebox.askyesno(
                "Kuzatuvni almashtirish",
                "Manzilni almashtirsangiz, hozirgi oyna ichidagi kuzatuv to‘xtaydi. Davom etasizmi?",
                parent=self.root,
            ):
                return False
            self.monitor.stop()
            self.monitor = None
            self.metric_state.config(text="O‘chiq", fg=self.TEXT)
            self.mon_card_local.config(text="O‘chiq", fg=self.TEXT)
        try:
            background_active, _pid = background_worker_status()
        except Exception:
            background_active = False
        if background_active:
            messagebox.showinfo(
                "Fon kuzatuvi haqida",
                "Alohida fon jarayoni avvalgi manzilni kuzatishda davom etadi. Yangi manzil uchun uni to‘xtatib, qayta ishga tushiring.",
                parent=self.root,
            )
        return True

    @staticmethod
    def _format_files_summary(paths: list[str]) -> str:
        if len(paths) == 1:
            return paths[0]
        names = ", ".join(Path(item).name or item for item in paths[:3])
        extra = "…" if len(paths) > 3 else ""
        return f"{len(paths)} ta tanlangan fayl ({names}{extra})"

    def _clear_selection_comparison_cache(self) -> None:
        self._last_files_comparison = None
        self._last_files_findings = None
        self._last_files_diff_count = None

    def _restore_baseline_selection_state(self) -> None:
        """Dastur ochilganda imzolangan etalon qamrovini xavfsiz tiklaydi."""
        try:
            scope_type, scope_value = self.database.get_baseline_scope()
        except Exception as exc:
            self._selection_mode = "folder"
            self._selected_files = []
            self._selection_display = ""
            self.folder.set("")
            self.status.set("Ogohlantirish: saqlangan etalon HMAC imzosi tasdiqlanmadi")
            self._safe_after(
                150,
                lambda msg=str(exc): messagebox.showwarning(
                    "Etalon yaxlitligi tasdiqlanmadi",
                    "Saqlangan etalonning HMAC imzosi tekshiruvdan o‘tmadi, shu sababli avvalgi tanlov avtomatik tiklanmadi.\n\n"
                    f"Tafsilot: {msg}",
                    parent=self.root,
                ),
            )
            return

        if scope_type == "files" and isinstance(scope_value, list) and scope_value:
            deduped: dict[str, str] = {}
            for item in scope_value:
                candidate = os.path.abspath(os.path.expanduser(str(item)))
                deduped.setdefault(os.path.normcase(candidate), candidate)
            paths = [deduped[key] for key in sorted(deduped)]
            summary = self._format_files_summary(paths)
            self._selection_mode = "files"
            self._selected_files = paths
            self._selection_display = summary
            self.folder.set(summary)

            unavailable: list[str] = []
            for file_path in paths:
                target = Path(file_path)
                try:
                    target.lstat()
                except OSError:
                    unavailable.append(f"{file_path} (topilmadi)")
                    continue
                if has_reparse_component(target):
                    unavailable.append(f"{file_path} (ramziy havola yoki maxsus yo‘naltirilgan manzil)")
                elif not target.is_file():
                    unavailable.append(f"{file_path} (oddiy fayl emas)")
            if unavailable:
                preview = "\n".join(unavailable[:5])
                extra = f"\n... yana {len(unavailable) - 5} ta fayl" if len(unavailable) > 5 else ""
                self.status.set(f"Tiklangan tanlovda {len(unavailable)} ta fayl diskda mavjud emas yoki xavfsiz emas")
                self._safe_after(
                    150,
                    lambda msg=preview + extra: messagebox.showwarning(
                        "Etalon fayllarining ba’zilari topilmadi",
                        "Avvalgi etalon fayllar tanlovi tiklandi, ammo ayrim fayllar diskda topilmadi yoki xavfsiz emas:\n\n"
                        f"{msg}\n\n"
                        "«Disk bilan solishtirish» orqali holatni tekshirishingiz yoki zaxiradan tiklashingiz mumkin.",
                        parent=self.root,
                    ),
                )
            else:
                self.status.set(f"Etalon tanlovi tiklandi: {summary}")
            return

        if scope_type == "folder" and isinstance(scope_value, str) and scope_value:
            folder_path = os.path.abspath(os.path.expanduser(scope_value))
            self._selection_mode = "folder"
            self._selected_files = []
            self._selection_display = folder_path
            self.folder.set(folder_path)
            target_dir = Path(folder_path)
            if not target_dir.is_dir() or has_reparse_component(target_dir):
                self.status.set("Ogohlantirish: avvalgi etalon jildi topilmadi yoki xavfsiz emas")
                self._safe_after(
                    150,
                    lambda path_str=folder_path: messagebox.showwarning(
                        "Etalon jildi mavjud emas",
                        "Avvalgi etalon jildi tiklandi, ammo u diskda topilmadi yoki ramziy havola/reparse orqali o‘tadi:\n\n"
                        f"{path_str}",
                        parent=self.root,
                    ),
                )
            else:
                self.status.set(f"Etalon jildi tiklandi: {folder_path}")

    def _choose_folder(self) -> None:
        selected = filedialog.askdirectory(title="Kuzatiladigan jildni tanlang", parent=self.root)
        if not selected:
            return
        normalized = os.path.abspath(os.path.expanduser(selected))
        current_mode, current_value = self._resolve_ui_target_selection()
        changing = current_mode != "folder" or (
            isinstance(current_value, str)
            and bool(current_value)
            and os.path.normcase(os.path.abspath(current_value)) != os.path.normcase(normalized)
        )
        if changing and not self._confirm_target_switch_if_monitoring():
            return
        self._selection_mode = "folder"
        self._selected_files = []
        self._selection_display = normalized
        self.folder.set(normalized)
        if changing:
            self._clear_selection_comparison_cache()
        self.status.set(f"Tanlangan jild: {normalized}")
        self._refresh_security_page()

    def _choose_single_file(self) -> None:
        selected = filedialog.askopenfilename(title="Kuzatiladigan bitta faylni tanlang", parent=self.root)
        if not selected:
            return
        normalized = os.path.abspath(os.path.expanduser(selected))
        current_mode, current_value = self._resolve_ui_target_selection()
        changing = current_mode != "files" or not isinstance(current_value, list) or [
            os.path.normcase(os.path.abspath(str(p))) for p in current_value
        ] != [os.path.normcase(normalized)]
        if changing and not self._confirm_target_switch_if_monitoring():
            return
        self._selection_mode = "files"
        self._selected_files = [normalized]
        self._selection_display = normalized
        self.folder.set(normalized)
        if changing:
            self._clear_selection_comparison_cache()
        self.status.set(f"Tanlangan fayl: {Path(normalized).name}")
        self._refresh_security_page()

    def _choose_multiple_files(self) -> None:
        selected_items = filedialog.askopenfilenames(
            title="Kuzatiladigan bir nechta faylni tanlang", parent=self.root
        )
        if not selected_items:
            return
        if isinstance(selected_items, str):
            try:
                selected_items = self.root.tk.splitlist(selected_items)
            except Exception:
                selected_items = (selected_items,) if selected_items else ()
        by_norm: dict[str, str] = {}
        for item in selected_items:
            if not item:
                continue
            abs_item = os.path.abspath(os.path.expanduser(str(item)))
            by_norm.setdefault(os.path.normcase(abs_item), abs_item)
        paths = [by_norm[key] for key in sorted(by_norm)]
        if not paths:
            return
        current_mode, current_value = self._resolve_ui_target_selection()
        changing = current_mode != "files" or not isinstance(current_value, list) or sorted(
            os.path.normcase(os.path.abspath(str(p))) for p in current_value
        ) != sorted(by_norm.keys())
        if changing and not self._confirm_target_switch_if_monitoring():
            return
        summary = self._format_files_summary(paths)
        self._selection_mode = "files"
        self._selected_files = paths
        self._selection_display = summary
        self.folder.set(summary)
        if changing:
            self._clear_selection_comparison_cache()
        self.status.set(f"{len(paths)} ta fayl tanlandi")
        self._refresh_security_page()

    def _resolve_ui_target_selection(self) -> tuple[str | None, object]:
        raw = self.folder.get().strip()
        if self._selection_mode == "files" and self._selected_files and raw == self._selection_display:
            return "files", list(self._selected_files)
        if not raw:
            return None, None
        candidate = os.path.abspath(os.path.expanduser(raw))
        if Path(candidate).is_file():
            return "files", [candidate]
        return "folder", raw

    def _get_stored_baseline_scope(self) -> tuple[str | None, object]:
        try:
            return self.database.get_baseline_scope()
        except Exception:
            return None, None

    def _format_stored_scope_label(self, scope_type: str | None, scope_value: object, *, short: bool = False) -> str:
        if scope_type == "files" and isinstance(scope_value, list):
            if len(scope_value) == 1:
                only = str(scope_value[0])
                return (Path(only).name or only) if short else f"1 ta fayl: {only}"
            if short:
                return f"{len(scope_value)} ta fayl"
            preview = ", ".join(Path(str(item)).name or str(item) for item in scope_value[:3])
            extra = "…" if len(scope_value) > 3 else ""
            return f"{len(scope_value)} ta tanlangan fayl ({preview}{extra})"
        if scope_type == "folder" and isinstance(scope_value, str) and scope_value:
            if not short:
                return scope_value
            label = Path(scope_value).name or scope_value
            return (label[:23] + "…") if len(label) > 26 else label
        return "Belgilanmagan"

    def _scan_baseline(self) -> None:
        target_mode, target_value = self._resolve_ui_target_selection()
        if target_mode is None or target_value is None:
            messagebox.showinfo("Manzil tanlanmagan", "Avval kuzatiladigan fayl yoki jildni tanlang.", parent=self.root)
            return
        if target_mode == "files":
            selected_paths = list(target_value)  # type: ignore[arg-type]
            for file_path in selected_paths:
                warning = protected_path_warning(file_path)
                if warning:
                    messagebox.showwarning("Administrator ruxsati kerak", warning, parent=self.root)
                    return
            accessible, access_error = check_targets_access(selected_paths)
            if not accessible:
                messagebox.showwarning("Faylga kirish imkoni yo‘q", access_error or "Tanlangan fayllarni o‘qib bo‘lmadi.", parent=self.root)
                return
            new_scope_desc = self._format_files_summary(selected_paths)
        else:
            folder = str(target_value)
            warning = protected_path_warning(folder)
            if warning:
                messagebox.showwarning("Administrator ruxsati kerak", warning, parent=self.root)
                return
            accessible, access_error = check_directory_access(folder)
            if not accessible:
                messagebox.showwarning("Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.", parent=self.root)
                return
            new_scope_desc = folder

        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali ishonchsiz", "Nazorat jurnali yaxlitligi tasdiqlanmadi. Avval jurnal muammosini hal qiling.", parent=self.root)
            return
        try:
            existing_count = self.database.count_baseline()
            prev_scope_type, prev_scope_value = self.database.get_baseline_scope()
        except Exception as exc:
            self._show_error(f"Etalon holatini tekshirib bo‘lmadi: {exc}")
            return
        if existing_count > 0 or prev_scope_type is not None:
            prev_desc = self._format_stored_scope_label(prev_scope_type, prev_scope_value, short=False)
            if not messagebox.askyesno(
                "Etalonni yangilashni tasdiqlang",
                "Diqqat! Oldin saqlangan etalon mavjud va yangi etalon uni to‘liq almashtiradi.\n\n"
                f"Avvalgi qamrov: {prev_desc}\n"
                f"Avvalgi etalon fayllari: {existing_count}\n"
                f"Yangi tanlov: {new_scope_desc}\n\n"
                "Tanlangan joriy fayllar ishonchli ekanini tekshirdingizmi?",
                parent=self.root,
            ):
                return

        self.status.set("Tanlangan fayllar tekshirilmoqda…" if target_mode == "files" else "Jild tekshirilmoqda…")
        chunk_bytes = self.preferences.scan_chunk_size_kb * 1024

        def worker() -> None:
            try:
                if target_mode == "files":
                    selected_paths = list(target_value)  # type: ignore[arg-type]
                    hashes, errors = scan_files_detailed(selected_paths, chunk_size=chunk_bytes)
                else:
                    hashes, errors = scan_directory_detailed(str(target_value), chunk_size=chunk_bytes)
                if errors:
                    details = "\n".join(f"{item.path}: {item.error}" for item in errors[:20])
                    extra = f"\n... yana {len(errors) - 20} ta xato" if len(errors) > 20 else ""
                    raise RuntimeError(
                        f"Tekshirish to‘liq bajarilmadi ({len(errors)} ta xato). "
                        "Avvalgi etalon saqlab qolindi; chala natija yozilmadi.\n\n"
                        + details + extra
                    )
                records = []
                for path, digest in hashes.items():
                    target = Path(path)
                    before = target.stat()
                    confirmed_digest = calculate_sha256(target, chunk_size=chunk_bytes)
                    after = target.stat()
                    before_state = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    after_state = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                    if before_state != after_state or confirmed_digest != digest:
                        raise RuntimeError(f"Fayl etalonga yozilishidan oldin o‘zgardi: {path}. Qayta tekshiring.")
                    records.append({
                        "path": path,
                        "sha256": digest,
                        "size": after.st_size,
                        "mtime_ns": after.st_mtime_ns,
                    })
                for record in records:
                    self.backup_store.store_file(record["path"], record["sha256"])
                if target_mode == "files":
                    self.database.replace_baseline(records, targets=[r["path"] for r in records])
                    event_path = records[0]["path"] if len(records) == 1 else f"{len(records)} ta tanlangan fayl"
                    event_details = (
                        f"Tanlangan fayllar uchun etalon yaratildi; fayllar soni={len(records)}; "
                        f"{self._operator_context()}"
                    )
                else:
                    self.database.replace_baseline(records, root=str(target_value))
                    event_path = str(target_value)
                    event_details = f"Etalon yaratildi; fayllar soni={len(records)}; {self._operator_context()}"
                audit_warning = None
                audit_event_id: int | None = None
                try:
                    audit_event_id = self.database.add_event("BASELINE_CREATED", event_path, details=event_details)
                except Exception as audit_error:
                    audit_warning = str(audit_error)
                self._safe_after(
                    0,
                    lambda warning=audit_warning, ev_id=audit_event_id: self._scan_done(
                        len(records), len(errors), warning, ev_id
                    ),
                )
            except Exception as exc:
                self._safe_after(0, lambda error=str(exc): self._show_error(error))

        threading.Thread(target=worker, daemon=True).start()

    def _scan_done(
        self,
        count: int,
        _errors: int,
        audit_warning: str | None = None,
        audit_event_id: int | None = None,
    ) -> None:
        self._mark_local_event_written(audit_event_id)
        self._last_files_comparison = None
        self._last_files_findings = None
        self._last_files_diff_count = None
        self.status.set(f"Tekshirish tugadi: {count} ta fayl; xatolar yo‘q")
        self._refresh_all_views()
        if audit_warning:
            messagebox.showwarning(
                "Etalon yaratildi, ammo jurnal qaydi saqlanmadi",
                f"Etalon yaratildi, lekin nazorat jurnaliga yozilmadi.\n\n{audit_warning}",
                parent=self.root,
            )
        else:
            messagebox.showinfo(
                "Tekshiruv yakunlandi",
                f"{count} ta fayl etalon va tekshirilgan zaxira nusxalariga saqlandi. Xatolar: 0.",
                parent=self.root,
            )

    def _start_monitor(self) -> None:
        target_mode, target_value = self._resolve_ui_target_selection()
        if target_mode is None or target_value is None:
            messagebox.showinfo("Manzil tanlanmagan", "Avval kuzatiladigan fayl yoki jildni tanlang.", parent=self.root)
            return
        if target_mode == "files":
            selected_paths = list(target_value)  # type: ignore[arg-type]
            for file_path in selected_paths:
                warning = protected_path_warning(file_path)
                if warning:
                    messagebox.showwarning("Administrator ruxsati kerak", warning, parent=self.root)
                    return
            accessible, access_error = check_targets_access(selected_paths, allow_missing=True)
            if not accessible:
                messagebox.showwarning("Faylga kirish imkoni yo‘q", access_error or "Tanlangan fayllarni o‘qib bo‘lmadi.", parent=self.root)
                return
            monitor_target_label = self._format_files_summary(selected_paths)
        else:
            folder = str(target_value)
            warning = protected_path_warning(folder)
            if warning:
                messagebox.showwarning("Administrator ruxsati kerak", warning, parent=self.root)
                return
            accessible, access_error = check_directory_access(folder)
            if not accessible:
                messagebox.showwarning("Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.", parent=self.root)
                return
            monitor_target_label = folder

        try:
            if self.monitor:
                self.monitor.stop()
            if target_mode == "files":
                self.monitor = FileMonitor(
                    None,
                    self.database,
                    callback=lambda event: self._safe_after(0, lambda ev=event: self._on_event(ev)),
                    debounce_seconds=self.preferences.debounce_seconds,
                    target_files=list(target_value),  # type: ignore[arg-type]
                )
            else:
                self.monitor = FileMonitor(
                    str(target_value),
                    self.database,
                    callback=lambda event: self._safe_after(0, lambda ev=event: self._on_event(ev)),
                    debounce_seconds=self.preferences.debounce_seconds,
                )
            self.monitor.start()
            self._record_ui_action(
                "MONITOR_STARTED",
                monitor_target_label,
                "Oyna ichidagi fayl kuzatuvi foydalanuvchi tomonidan boshlandi",
            )
            self._local_monitor_failure_reported = False
            self.metric_state.config(text="Faol", fg=self.ACCENT)
            self.mon_card_local.config(text="Faol", fg=self.ACCENT)
            self.status.set("Haqiqiy vaqtdagi kuzatuv faol. Bu rejim dastur oynasi ochiq turganida ishlaydi.")
        except Exception as exc:
            if self.monitor is not None:
                try:
                    self.monitor.stop()
                except Exception:
                    pass
                self.monitor = None
            self.metric_state.config(text="XATO", fg=self.RED)
            self.mon_card_local.config(text="XATO", fg=self.RED)
            self._show_error(str(exc))

    def _stop_monitor(self) -> None:
        if self.monitor:
            try:
                self.monitor.stop()
            finally:
                self.monitor = None
            target_dir = self.folder.get().strip() or "FIM"
            if self._closing:
                try:
                    self.database.add_event(
                        "MONITOR_STOPPED",
                        target_dir,
                        details=f"Oyna ichidagi fayl kuzatuvi dastur yopilishida to‘xtatildi; {self._operator_context()}",
                    )
                except Exception:
                    pass
                return
            self._record_ui_action(
                "MONITOR_STOPPED",
                target_dir,
                "Oyna ichidagi fayl kuzatuvi foydalanuvchi tomonidan to‘xtatildi",
            )
        if self._closing:
            return
        self.metric_state.config(text="O‘chiq", fg=self.TEXT)
        self.mon_card_local.config(text="O‘chiq", fg=self.TEXT)
        self.status.set("Kuzatuv to‘xtatildi")

    def _on_event(self, event: dict[str, Any]) -> None:
        if self._closing:
            return
        self._mark_local_event_written(event.get("id"))
        self._refresh_all_views()
        event_type = str(event.get("event_type") or "UNKNOWN")
        if event_type == "JOURNAL_INTEGRITY_ERROR" or (
            event_type == "SECURITY_ERROR" and self.monitor is not None and self.monitor._closed
        ):
            self._local_monitor_failure_reported = True
            self.metric_state.config(text="XATO", fg=self.RED)
            self.mon_card_local.config(text="XATO", fg=self.RED)
        path = str(event.get("path") or "")
        self.status.set(f"Yangi hodisa aniqlandi: {self._event_label(event_type)} — {path}")
        if self.preferences.popup_alerts_enabled:
            alert = self.alert_manager.evaluate(event)
            if alert is not None:
                self._show_alert(alert.title, alert.message, alert.severity)

    def _show_alert(self, title: str, message: str, severity: str) -> None:
        if self._closing:
            return
        try:
            if not self.root.winfo_exists():
                return
        except tk.TclError:
            return
        active_alert = getattr(self, "_active_alert", None)
        if active_alert is not None:
            try:
                if active_alert.winfo_exists():
                    active_alert.destroy()
            except tk.TclError:
                pass
        if not isinstance(self.root, tk.Misc):
            return
        palette = {
            "KRITIK": ("#3b1e2b", "#ff7188"),
            "YUQORI": ("#39271e", "#ffad78"),
        }
        background, accent = palette.get(severity, ("#1d2d43", self.ACCENT))
        popup = tk.Toplevel(self.root)
        self._active_alert = popup
        popup.title("Xavfsizlik ogohlantirishi")
        popup.configure(bg=background)
        popup.resizable(False, False)
        popup.transient(self.root)
        popup.attributes("-topmost", True)
        frame = tk.Frame(popup, bg=background, padx=20, pady=16)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=f"{self._risk_label(severity)} XAVF", bg=background, fg=accent, font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(frame, text=title, bg=background, fg=self.TEXT, font=("Segoe UI Semibold", 12)).pack(anchor="w", pady=(5, 7))
        tk.Label(frame, text=message, bg=background, fg=self.MUTED, font=("Segoe UI", 9), justify="left", wraplength=420).pack(anchor="w")
        ttk.Button(frame, text="Yopish", command=popup.destroy).pack(anchor="e", pady=(12, 0))
        popup.update_idletasks()
        width = popup.winfo_width()
        x = self.root.winfo_rootx() + max(20, self.root.winfo_width() - width - 28)
        y = self.root.winfo_rooty() + 70
        popup.geometry(f"+{x}+{y}")
        popup.after(8000, lambda: popup.destroy() if popup.winfo_exists() else None)

    def _refresh_events(self) -> None:
        selected_event_id: int | None = None
        try:
            current_selection = self.table.selection()
            if current_selection and hasattr(self.table, "item"):
                selected_values = self.table.item(current_selection[0], "values")
                if selected_values and len(selected_values) > 2 and selected_values[2] != "HODISA TOPILMADI":
                    selected_event_id = int(selected_values[0])
        except (AttributeError, TypeError, ValueError, tk.TclError):
            selected_event_id = None

        table_yview: float | None = None
        if hasattr(self.table, "yview") and hasattr(self.table, "yview_moveto"):
            try:
                view = self.table.yview()
                if view:
                    table_yview = float(view[0])
            except (AttributeError, TypeError, ValueError, tk.TclError):
                table_yview = None
        monitor_yview: float | None = None
        if hasattr(self, "monitor_table") and hasattr(self.monitor_table, "yview") and hasattr(self.monitor_table, "yview_moveto"):
            try:
                mon_view = self.monitor_table.yview()
                if mon_view:
                    monitor_yview = float(mon_view[0])
            except (AttributeError, TypeError, ValueError, tk.TclError):
                monitor_yview = None

        for item in self.table.get_children():
            self.table.delete(item)
        if hasattr(self, "dashboard_events_table"):
            for item in self.dashboard_events_table.get_children():
                self.dashboard_events_table.delete(item)
        if hasattr(self, "monitor_table"):
            for item in self.monitor_table.get_children():
                self.monitor_table.delete(item)

        try:
            events = self.database.get_events(self.preferences.event_display_limit)
        except Exception as exc:
            err_msg = f"Jurnalni o‘qib bo‘lmadi: {exc}"
            self.table.insert("", "end", values=(0, "—", "JURNAL XATOSI", "JIDDIY", "—", err_msg, "—"), tags=("critical",))
            if hasattr(self, "dashboard_events_table"):
                self.dashboard_events_table.insert("", "end", values=("—", "JURNAL XATOSI", "JIDDIY", err_msg), tags=("critical",))
            if hasattr(self, "monitor_table"):
                self.monitor_table.insert("", "end", values=("—", "JURNAL XATOSI", "JIDDIY", err_msg, "—"), tags=("critical",))
            return

        self._event_rows = {}
        query = self.event_search.get().strip().lower() if hasattr(self, "event_search") else ""
        if query == "hodisani izlash...":
            query = ""
        selected_risk_label = self.risk_filter.get() if hasattr(self, "risk_filter") else "Barcha darajalar"
        selected_risk = {
            "JIDDIY": "KRITIK",
            "YUQORI": "YUQORI",
            "O‘RTA": "O'RTA",
            "PAST": "PAST",
            "ANIQLANMAGAN": "NOMA'LUM",
        }.get(selected_risk_label, selected_risk_label)

        visible_count = 0
        restored_iid: str | None = None
        for idx, event in enumerate(events):
            digest = event.get("new_sha256") or "—"
            event_type = event.get("event_type", "")
            risk = classify_event_risk(event_type)
            risk_tag = {
                "KRITIK": "critical",
                "YUQORI": "high",
                "O'RTA": "medium",
                "PAST": "low",
            }.get(risk, "unknown")
            unsigned_suffix = " [ESKI YOZUV, IMZOSIZ]" if event.get("integrity_status") == "Eski yozuv — imzosiz" else ""
            event_type_label = self._event_label(event_type) + unsigned_suffix
            risk_label = self._risk_label(risk)
            path = str(event.get("path", ""))
            file_name = Path(path).name or path if path else "—"
            created_at = event.get("created_at", "")
            event_id = int(event.get("id") or 0)
            self._event_rows[event_id] = event

            if hasattr(self, "dashboard_events_table") and idx < 10:
                self.dashboard_events_table.insert("", "end", values=(created_at, event_type_label, risk_label, path), tags=(risk_tag,))
            if hasattr(self, "monitor_table") and idx < 60:
                self.monitor_table.insert("", "end", values=(created_at, event_type_label, risk_label, path, digest), tags=(risk_tag,))

            if selected_risk != "Barcha darajalar" and risk != selected_risk:
                continue
            searchable = " ".join((
                str(created_at), str(event_type), str(event_type_label),
                str(risk), str(risk_label), str(file_name), str(path), str(digest),
                str(event.get("old_sha256") or ""), str(event.get("details") or ""),
            )).lower()
            if query and query not in searchable:
                continue
            inserted_iid = self.table.insert(
                "", "end",
                values=(event_id, created_at, event_type_label, risk_label, file_name, path, digest),
                tags=(risk_tag,),
            )
            if selected_event_id is not None and event_id == selected_event_id:
                restored_iid = inserted_iid
            visible_count += 1

        if visible_count == 0:
            self.table.insert(
                "", "end",
                values=(0, "—", "HODISA TOPILMADI", "—", "—", "Izlash yoki xavf darajasi bo‘yicha natija topilmadi", "—"),
                tags=("unknown",),
            )
        elif restored_iid is not None and hasattr(self.table, "selection_set"):
            try:
                self.table.selection_set(restored_iid)
                if hasattr(self.table, "focus"):
                    self.table.focus(restored_iid)
            except tk.TclError:
                pass
        if visible_count > 0 and table_yview is not None and table_yview > 0.0:
            try:
                self.table.yview_moveto(min(max(table_yview, 0.0), 1.0))
            except (AttributeError, tk.TclError):
                pass
        if monitor_yview is not None and monitor_yview > 0.0 and hasattr(self, "monitor_table"):
            try:
                self.monitor_table.yview_moveto(min(max(monitor_yview, 0.0), 1.0))
            except (AttributeError, tk.TclError):
                pass
        self._update_event_inspector()

    def _update_event_inspector(self, _event=None) -> None:
        if not hasattr(self, "event_inspector_title"):
            return
        selection = self.table.selection()
        if not selection:
            self.event_inspector_title.config(text="Hodisani tanlang — oldingi/yangi SHA-256 va HMAC holati shu yerda ko‘rinadi")
            self.event_inspector_body.config(text="—")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        try:
            event_id = int(values[0])
        except (TypeError, ValueError):
            return
        event = self._event_rows.get(event_id, {})
        self.event_inspector_title.config(text=f"#{event_id} · {values[2]} ({values[3]}) — {values[5]}")
        old_sha = event.get("old_sha256") or "—"
        new_sha = event.get("new_sha256") or "—"
        integrity = event.get("integrity_status") or "Aniqlanmagan"
        details = str(event.get("details") or "Qo‘shimcha izoh yo‘q").replace("\n", " | ")
        self.event_inspector_body.config(
            text=f"Holat: {integrity}   |   Oldingi SHA-256: {old_sha}   |   Yangi SHA-256: {new_sha}\nIzoh: {details}"
        )

    def _select_all_search(self, event):
        if event.widget is self.search_entry:
            event.widget.select_range(0, "end")
            event.widget.icursor("end")
            return "break"
        return None

    def _shortcut_if_not_typing(self, event, action):
        if isinstance(event.widget, (tk.Entry, ttk.Entry, tk.Text, ttk.Combobox)):
            return None
        action()
        return "break"

    def _copy_path_shortcut(self, event):
        if event.widget is self.table or (hasattr(self, "files_table") and event.widget is self.files_table):
            self._copy_selected_path()
            return "break"
        return None

    def _copy_hash_shortcut(self, event):
        if event.widget is self.table or (hasattr(self, "files_table") and event.widget is self.files_table):
            self._copy_selected_hash()
            return "break"
        return None

    def _copy_selected_hash(self) -> None:
        if self._current_screen == "files" and hasattr(self, "files_table"):
            sel = self.files_table.selection()
            if sel:
                vals = self.files_table.item(sel[0], "values")
                if vals and vals[3] and vals[3] != "—":
                    self.root.clipboard_clear()
                    self.root.clipboard_append(str(vals[3]))
                    self.status.set("Etalon SHA-256 xeshi buferga nusxalandi")
                    return
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa olish uchun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        value = str(values[6] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("SHA-256 xeshi buferga nusxalandi")

    def _copy_selected_path(self) -> None:
        if self._current_screen == "files" and hasattr(self, "files_table"):
            sel = self.files_table.selection()
            if sel:
                vals = self.files_table.item(sel[0], "values")
                if vals and vals[1]:
                    self.root.clipboard_clear()
                    self.root.clipboard_append(str(vals[1]))
                    self.status.set("Fayl manzili buferga nusxalandi")
                    return
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa olish uchun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        value = str(values[5] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("Fayl manzili buferga nusxalandi")

    def _show_event_context_menu(self, event) -> None:
        row = self.table.identify_row(event.y)
        if not row:
            return
        self.table.selection_set(row)
        menu = tk.Menu(
            self.root, tearoff=False, bg=self.PANEL_ALT, fg=self.TEXT,
            activebackground="#24476a", activeforeground="#ffffff",
        )
        menu.add_command(label="Fayl manzilidan nusxa olish", command=self._copy_selected_path)
        menu.add_command(label="SHA-256 xeshidan nusxa olish", command=self._copy_selected_hash)
        menu.add_separator()
        menu.add_command(label="Hodisa tafsilotlarini ochish", command=self._show_selected_event)
        menu.add_command(label="Tanlangan faylni tiklash", command=self._restore_selected_event)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _clear_event_filters(self) -> None:
        self.event_search.set("")
        self.risk_filter.set("Barcha darajalar")
        self._refresh_events()

    def _show_selected_event(self, _event=None) -> None:
        selection = self.table.selection()
        if not selection:
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        labels = ("Hodisa raqami", "Vaqt", "Hodisa turi", "Xavf darajasi", "Fayl nomi", "To‘liq manzil", "Yangi SHA-256 xeshi")
        details = "\n\n".join(f"{label}:\n{value}" for label, value in zip(labels, values))
        try:
            event = self._event_rows.get(int(values[0]), {})
        except (TypeError, ValueError):
            event = {}
        extra = (
            ("Oldingi SHA-256 xeshi", event.get("old_sha256") or "—"),
            ("Jurnal yaxlitligi", event.get("integrity_status") or "Aniqlanmagan"),
            ("Izoh", event.get("details") or "Qo‘shimcha izoh yo‘q"),
        )
        details += "\n\n" + "\n\n".join(f"{label}:\n{value}" for label, value in extra)
        messagebox.showinfo("Hodisa tafsilotlari", details, parent=self.root)

    def _restore_selected_event(self) -> None:
        selection = self.table.selection()
        if not selection:
            messagebox.showinfo("Hodisa tanlanmagan", "Tiklash uchun nazorat jadvalidan hodisani tanlang.", parent=self.root)
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        try:
            event_id = int(values[0])
        except (TypeError, ValueError):
            return
        event = self._event_rows.get(event_id)
        if not event:
            messagebox.showwarning("Hodisa topilmadi", "Jadvalni qayta yuklang va hodisani yana tanlang.", parent=self.root)
            return
        event_type = str(event.get("event_type") or "")
        if event_type not in {"MODIFIED", "DELETED", "MOVED"}:
            messagebox.showwarning(
                "Tiklash mumkin emas",
                "Faqat o‘zgartirilgan, o‘chirilgan yoki ko‘chirilgan faylni tiklash mumkin.",
                parent=self.root,
            )
            return
        self._restore_baseline_path(
            path=str(event.get("path") or ""),
            new_sha=str(event.get("new_sha256") or "") or None,
            source_event_id=event_id,
        )

    def _restore_baseline_path(
        self,
        path: str,
        *,
        new_sha: str | None = None,
        source_event_id: int | None = None,
    ) -> None:
        try:
            baseline = self.database.get_baseline(path)
            scope_type, scope_value = self.database.get_baseline_scope()
        except Exception as exc:
            self._show_error(f"Etalon ma’lumotini o‘qib bo‘lmadi: {exc}")
            return
        old_digest = str((baseline or {}).get("sha256") or "")
        if not path or not old_digest:
            messagebox.showwarning("Etalon ma’lumoti yetarli emas", "Ushbu fayl uchun etalonda oldingi xesh topilmadi.", parent=self.root)
            return
        if scope_type == "files" and isinstance(scope_value, list):
            if not self.database.verify_baseline_targets(scope_value):
                messagebox.showwarning("Etalon mos emas", "Tanlangan fayllar ro‘yxati imzolangan etalon bilan mos emas.", parent=self.root)
                return
        elif scope_type == "folder" and isinstance(scope_value, str) and scope_value:
            selected_mode, selected_val = self._resolve_ui_target_selection()
            folder = str(selected_val) if selected_mode == "folder" and selected_val else scope_value
            if not self.database.verify_baseline_root(folder):
                messagebox.showwarning("Jild mos emas", "Tanlangan jild ushbu etalon bilan mos emas.", parent=self.root)
                return
        else:
            messagebox.showwarning("Etalon qamrovi aniqlanmadi", "Kuzatiladigan jild yoki tanlangan fayllar qamrovi aniqlanmadi.", parent=self.root)
            return
        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali ishonchsiz", "Tiklash taqiqlandi: avval nazorat jurnalining HMAC yaxlitligini tekshirish zarur.", parent=self.root)
            return
        if not self.backup_store.has_snapshot(old_digest):
            messagebox.showerror("Zaxira nusxasi topilmadi", "Ushbu etalon uchun tekshirilgan zaxira nusxasi mavjud emas.", parent=self.root)
            return
        confirmed = messagebox.askyesno(
            "Faylni tiklashga rozilik bering",
            f"Quyidagi fayl etalonda saqlangan avvalgi holatiga qaytariladi:\n\n{path}\n\n"
            "Faylning hozirgi mazmuni zaxira nusxasi bilan almashtiriladi. Davom etishga rozimisiz?",
            parent=self.root,
        )
        if not confirmed:
            return
        try:
            if scope_type == "files" and isinstance(scope_value, list):
                restored = self.backup_store.restore_file(path, old_digest, allowed_targets=scope_value)
            else:
                restored = self.backup_store.restore_file(path, old_digest, str(scope_value))
            event_note = (
                f"Foydalanuvchi roziligi bilan etalon nusxasi tiklandi; dastlabki hodisa raqami={source_event_id}; {self._operator_context()}"
                if source_event_id is not None
                else f"Foydalanuvchi roziligi bilan etalon nusxasi tiklandi; {self._operator_context()}"
            )
            try:
                restored_event_id = self.database.add_event(
                    "RESTORED", path,
                    old_sha256=new_sha,
                    new_sha256=old_digest,
                    details=event_note,
                )
                self._mark_local_event_written(restored_event_id)
            except Exception as audit_error:
                messagebox.showwarning(
                    "Fayl tiklandi, ammo nazorat jurnaliga yozishda xato yuz berdi",
                    f"Fayl tiklandi: {restored}\nNazorat jurnaliga yozishda xato: {audit_error}",
                    parent=self.root,
                )
                self._refresh_all_views()
                return
            self._refresh_all_views()
            messagebox.showinfo("Tiklash yakunlandi", f"Fayl etalondagi holatiga qaytarildi:\n{restored}", parent=self.root)
        except Exception as exc:
            self._show_error(f"Faylni tiklab bo‘lmadi: {exc}")

    def _get_stored_baseline_root(self) -> str | None:
        try:
            with self.database._connect() as connection:
                return self.database._baseline_root(connection)
        except Exception:
            return None

    # ---- Screen 2: Real vaqt monitoringi ----
    def _refresh_monitor_feed(self) -> None:
        if not hasattr(self, "monitor_table"):
            return
        monitor_yview: float | None = None
        if hasattr(self.monitor_table, "yview") and hasattr(self.monitor_table, "yview_moveto"):
            try:
                view = self.monitor_table.yview()
                if view:
                    monitor_yview = float(view[0])
            except (AttributeError, TypeError, ValueError, tk.TclError):
                monitor_yview = None
        for item in self.monitor_table.get_children():
            self.monitor_table.delete(item)
        try:
            events = self.database.get_events(min(60, self.preferences.event_display_limit))
        except Exception as exc:
            err_msg = f"Jurnalni o‘qib bo‘lmadi: {exc}"
            self.monitor_table.insert("", "end", values=("—", "JURNAL XATOSI", "JIDDIY", err_msg, "—"), tags=("critical",))
            return
        for event in events:
            digest = event.get("new_sha256") or "—"
            event_type = event.get("event_type", "")
            risk = classify_event_risk(event_type)
            risk_tag = {
                "KRITIK": "critical",
                "YUQORI": "high",
                "O'RTA": "medium",
                "PAST": "low",
            }.get(risk, "unknown")
            unsigned_suffix = " [ESKI YOZUV, IMZOSIZ]" if event.get("integrity_status") == "Eski yozuv — imzosiz" else ""
            event_type_label = self._event_label(event_type) + unsigned_suffix
            risk_label = self._risk_label(risk)
            self.monitor_table.insert(
                "",
                "end",
                values=(event.get("created_at", ""), event_type_label, risk_label, event.get("path", ""), digest),
                tags=(risk_tag,),
            )
        if events and monitor_yview is not None and monitor_yview > 0.0:
            try:
                self.monitor_table.yview_moveto(min(max(monitor_yview, 0.0), 1.0))
            except (AttributeError, tk.TclError):
                pass

    def _refresh_monitor_page(self, *, refresh_feed: bool = True) -> None:
        if not hasattr(self, "mon_card_local"):
            return
        if self.monitor is not None and not self.monitor._closed and self.monitor._observer and self.monitor._observer.is_alive():
            self.mon_card_local.config(text="Faol", fg=self.ACCENT)
        elif self._local_monitor_failure_reported:
            self.mon_card_local.config(text="XATO", fg=self.RED)
        else:
            self.mon_card_local.config(text="O‘chiq", fg=self.TEXT)
        self.mon_card_debounce.config(text=f"{self.preferences.debounce_seconds} s", fg=Palette.PURPLE)
        if refresh_feed:
            self._refresh_monitor_feed()
        self._refresh_worker_log_preview()

    def _refresh_worker_log_preview(self) -> None:
        if not hasattr(self, "worker_log_text"):
            return
        if not WORKER_LOG.is_file():
            content = f"Fon kuzatuvi qaydlari fayli hali yaratilmagan:\n{WORKER_LOG}\n\nFon kuzatuvi ishga tushirilgach, texnik qaydlar shu yerda ko‘rinadi."
        elif has_reparse_component(WORKER_LOG):
            content = "XAVFSIZLIK XATOSI: worker.log ramziy havola yoki maxsus yo‘naltirilgan manzilda joylashgan."
        else:
            try:
                lines = _read_tail_lines(WORKER_LOG)
                content = "\n".join(lines[-150:]) if lines else "worker.log fayli bo‘sh."
            except OSError as exc:
                content = f"worker.log faylini o‘qishda xato: {exc}"
        self.worker_log_text.configure(state="normal")
        self.worker_log_text.delete("1.0", "end")
        self.worker_log_text.insert("1.0", content)
        self.worker_log_text.see("end")
        self.worker_log_text.configure(state="disabled")

    # ---- Screen 3: Fayllar va papkalar ----
    def _refresh_files_page(
        self,
        status_overrides: dict[str, tuple[str, str]] | None = None,
        *,
        preserve_comparison: bool = False,
        findings_override: list[IntegrityFinding] | None = None,
    ) -> None:
        if not hasattr(self, "files_table"):
            return
        if findings_override is not None:
            self._last_files_findings = list(findings_override)
            self._last_files_comparison = {item.path: (item.status, item.tag) for item in findings_override}
        elif status_overrides is not None:
            self._last_files_comparison = dict(status_overrides)
            self._last_files_findings = None
        elif preserve_comparison:
            status_overrides = self._last_files_comparison
            findings_override = self._last_files_findings
        else:
            self._last_files_comparison = None
            self._last_files_findings = None
            self._last_files_diff_count = None

        for item in self.files_table.get_children():
            self.files_table.delete(item)
        scope_type, scope_value = self._get_stored_baseline_scope()
        short_root = self._format_stored_scope_label(scope_type, scope_value, short=True)
        self.files_card_root.config(text=short_root, fg=self.TEXT)
        try:
            rows = self.database.get_all_baseline()
            self._baseline_rows_cache = rows
        except Exception as exc:
            self._baseline_rows_cache = []
            self.files_card_total.config(text="XATO", fg=self.RED)
            self.files_card_size.config(text="—", fg=self.MUTED)
            self.files_card_changed.config(text="Tekshirilmadi", fg=self.RED)
            self.files_table.insert("", "end", values=("XATO", f"Etalon bazasini o‘qib bo‘lmadi: {exc}", "—", "—", "—", "XATO"), tags=("changed",))
            return

        total_size = sum(int(r.get("size") or 0) for r in rows)
        self.files_card_total.config(text=str(len(rows)), fg=self.ACCENT if rows else self.TEXT)
        self.files_card_size.config(text=_format_size(total_size), fg=self.TEXT)
        if findings_override is None and status_overrides is None:
            self.files_card_changed.config(text="Tekshirilmagan", fg=Palette.YELLOW)
        elif self._last_files_diff_count is not None:
            self.files_card_changed.config(
                text="0 ta farq" if self._last_files_diff_count == 0 else f"{self._last_files_diff_count} ta farq",
                fg=self.ACCENT if self._last_files_diff_count == 0 else self.RED,
            )

        query = self.files_search.get().strip().lower() if hasattr(self, "files_search") else ""
        shown = 0
        if findings_override is not None:
            for item in findings_override:
                digest_display = item.expected_sha256 or item.actual_sha256 or "—"
                if query and query not in item.path.lower() and query not in digest_display.lower() and query not in item.status.lower():
                    continue
                size_text = _format_size(item.size)
                self.files_table.insert(
                    "", "end",
                    values=(item.name, item.path, size_text, digest_display, item.updated_at, item.status),
                    tags=(item.tag,),
                )
                shown += 1
        else:
            for row in rows:
                path = str(row["path"])
                digest = str(row["sha256"])
                if query and query not in path.lower() and query not in digest.lower():
                    continue
                name = Path(path).name or path
                size_text = _format_size(int(row.get("size") or 0))
                updated = str(row.get("updated_at") or "—")
                if status_overrides and path in status_overrides:
                    state_label, tag = status_overrides[path]
                else:
                    state_label, tag = ("Bazadagi etalon", "unknown")
                self.files_table.insert("", "end", values=(name, path, size_text, digest, updated, state_label), tags=(tag,))
                shown += 1
        if shown == 0:
            self.files_table.insert(
                "", "end",
                values=("—", "Etalon bazasida mos fayllar topilmadi", "—", "—", "—", "—"),
                tags=("unknown",),
            )

    def _compare_files_with_disk(self) -> None:
        try:
            rows = self.database.get_all_baseline()
        except Exception as exc:
            self._show_error(f"Etalon bazasini o‘qib bo‘lmadi: {exc}")
            return
        if not rows:
            messagebox.showinfo("Etalon bo‘sh", "Solishtirish uchun avval etalon yarating.", parent=self.root)
            return
        self.status.set("Etalon fayllari disk bilan solishtirilmoqda…")
        chunk_bytes = self.preferences.scan_chunk_size_kb * 1024

        def worker() -> None:
            try:
                findings = verify_integrity_against_baseline(self.database, chunk_size=chunk_bytes)
                diff_count = sum(1 for item in findings if item.status != "Yaxlit")
                journal_warning = None
                if diff_count > 0:
                    try:
                        record_comparison_events(
                            self.database,
                            findings,
                            details_prefix=f"Disk bilan solishtirish ({self._operator_context()})",
                        )
                    except Exception as exc:
                        journal_warning = str(exc)

                def finish() -> None:
                    self._last_files_diff_count = diff_count
                    self._refresh_events()
                    self._initialize_event_watermark()
                    self._update_metrics()
                    self._refresh_monitor_page(refresh_feed=True)
                    self._refresh_files_page(findings_override=findings)
                    self._refresh_reports_page()
                    self.files_card_changed.config(
                        text="0 ta farq" if diff_count == 0 else f"{diff_count} ta farq",
                        fg=self.ACCENT if diff_count == 0 else self.RED,
                    )
                    self.status.set(
                        f"Disk bilan solishtirish yakunlandi: {len(findings)} ta tekshiruvdan {diff_count} tasida farq topildi"
                    )
                    if journal_warning:
                        messagebox.showwarning(
                            "Nazorat jurnaliga yozishda xato",
                            f"Farqlar aniqlandi, ammo jurnalga yozib bo‘lmadi:\n{journal_warning}",
                            parent=self.root,
                        )

                self._safe_after(0, finish)
            except Exception as exc:
                self._safe_after(0, lambda error=str(exc): self._show_error(error))

        threading.Thread(target=worker, daemon=True).start()

    def _verify_selected_baseline_file(self) -> None:
        selection = self.files_table.selection()
        if not selection:
            messagebox.showinfo("Fayl tanlanmagan", "Tekshirish uchun jadvaldan faylni tanlang.", parent=self.root)
            return
        values = self.files_table.item(selection[0], "values")
        if not values or values[0] in {"—", "XATO"}:
            return
        path, expected = str(values[1]), str(values[3])
        if str(values[5]) == "Yangi":
            messagebox.showinfo(
                "Yangi fayl aniqlandi",
                f"Bu fayl joriy etalonda mavjud emas (diskda yangi paydo bo‘lgan):\n\nManzil: {path}\nSHA-256: {expected}",
                parent=self.root,
            )
            return
        target = Path(path)
        try:
            try:
                target.lstat()
            except FileNotFoundError:
                messagebox.showwarning("O‘chirilgan", f"Avval mavjud bo‘lgan fayl diskda topilmadi:\n{path}", parent=self.root)
                return
            if has_reparse_component(target):
                raise PermissionError("Fayl yoki ota katalogi ramziy havola/maxsus yo‘naltirilgan manzilda.")
            if not target.is_file():
                messagebox.showwarning("Tekshirib bo‘lmadi", f"Manzil oddiy fayl emas:\n{path}", parent=self.root)
                return
            actual = calculate_sha256(target, chunk_size=self.preferences.scan_chunk_size_kb * 1024)
            if actual == expected:
                messagebox.showinfo(
                    "Yaxlit — o‘zgarish aniqlanmadi",
                    f"Fayl etalonga to‘liq mos keladi.\n\nManzil: {path}\nSHA-256: {actual}",
                    parent=self.root,
                )
            else:
                messagebox.showwarning(
                    "O‘zgargan!",
                    f"Fayl xeshi etalon bilan mos kelmadi.\n\nManzil: {path}\nEtalon: {expected}\nJoriy:  {actual}",
                    parent=self.root,
                )
        except Exception as exc:
            self._show_error(f"Tekshirib bo‘lmadi: {exc}")

    def _restore_selected_baseline_file(self) -> None:
        selection = self.files_table.selection()
        if not selection:
            messagebox.showinfo("Fayl tanlanmagan", "Tiklash uchun jadvaldan faylni tanlang.", parent=self.root)
            return
        values = self.files_table.item(selection[0], "values")
        if not values or values[0] in {"—", "XATO"}:
            return
        self._restore_baseline_path(str(values[1]))

    # ---- Screen 5: Xavfsizlik markazi ----
    def _refresh_security_page(self) -> None:
        if not hasattr(self, "sec_card_baseline"):
            return
        self._run_security_diagnostics()

    def _run_security_diagnostics(self) -> None:
        baseline_ok = self.database.verify_baseline_integrity()
        guard_ok = self.database._verify_event_guard()
        journal_ok = self.database.verify_event_integrity()
        try:
            key_bytes = self.database.integrity._load_existing_key()
            key_ok = len(key_bytes) == 32
            key_msg = f"Yaroqli ({len(key_bytes)} bayt)"
        except Exception as exc:
            key_ok = False
            key_msg = f"Xato: {exc}"

        target_mode, target_value = self._resolve_ui_target_selection()
        storage_safe = not has_reparse_component(self.database.database_path) and not has_reparse_component(self.database.database_path.parent)
        if target_mode == "files" and isinstance(target_value, list):
            folder_safe = storage_safe and all(not has_reparse_component(p) for p in target_value)
            selected_desc = self._format_files_summary(target_value)
        else:
            folder = str(target_value or "")
            folder_safe = storage_safe and (not folder or not has_reparse_component(folder))
            selected_desc = folder or "Tanlanmagan"

        scope_type, scope_value = self._get_stored_baseline_scope()
        scope_desc = self._format_stored_scope_label(scope_type, scope_value, short=False)

        self.sec_card_baseline.config(text="Ishonchli" if baseline_ok else "XATO", fg=self.ACCENT if baseline_ok else self.RED)
        self.sec_card_journal.config(text="Butun" if journal_ok else "XATO", fg=self.ACCENT if journal_ok else self.RED)
        self.sec_card_key.config(text="Himoyalangan" if key_ok else "XATO", fg=self.ACCENT if key_ok else self.RED)
        self.sec_card_path.config(text="Xavfsiz" if folder_safe else "XAVF", fg=self.ACCENT if folder_safe else self.RED)

        lines = [
            f"Tekshiruv vaqti: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "-" * 72,
            f"1. Etalon HMAC-SHA256 imzosi:      {'TASDIQLANDI' if baseline_ok else 'XATO / BUZILGAN'}",
            f"2. Bog‘langan etalon qamrovi:     {scope_desc}",
            f"3. Jurnal himoya belgisi (guard):  {'TASDIQLANDI' if guard_ok else 'XATO / TOPILMADI'} ({self.database._event_guard_path})",
            f"4. Nazorat jurnali HMAC zanjiri:   {'TASDIQLANDI' if journal_ok else 'XATO / BUZILGAN'}",
            f"5. Kriptografik kalit holati:      {key_msg} ({self.database.integrity.key_path})",
            f"6. Ma’lumotlar ombori yo‘l xavfs.: {'Symlink/Reparse yo‘q' if storage_safe else 'XAVFLI HAVOLA ANIQLANDI'}",
            f"7. Windows Administrator huquqi:   {'Ha' if is_windows_admin() else 'Yo‘q (oddiy foydalanuvchi)'}",
            f"8. Tanlangan manzil:               {selected_desc}",
        ]
        self.security_diag_text.configure(state="normal")
        self.security_diag_text.delete("1.0", "end")
        self.security_diag_text.insert("1.0", "\n".join(lines))
        self.security_diag_text.configure(state="disabled")

    def _audit_selected_folder_security(self) -> None:
        target_mode, target_value = self._resolve_ui_target_selection()
        if target_mode is None or target_value is None:
            messagebox.showinfo("Manzil tanlanmagan", "Avval tekshiriladigan fayl yoki jildni tanlang.", parent=self.root)
            return
        self._run_security_diagnostics()
        if target_mode == "files":
            selected_paths = list(target_value)  # type: ignore[arg-type]
            warning = next((protected_path_warning(p) for p in selected_paths if protected_path_warning(p)), None)
            accessible, access_err = check_targets_access(selected_paths)
            root_match = self.database.verify_baseline_targets(selected_paths)
            desc = self._format_files_summary(selected_paths)
        else:
            folder = str(target_value)
            warning = protected_path_warning(folder)
            accessible, access_err = check_directory_access(folder)
            root_match = self.database.verify_baseline_root(folder)
            desc = folder
        report = [
            "",
            f"Tanlangan manzil auditi: {desc}",
            f"  - Himoyalangan tizim jildi ogohlantirishi: {warning or 'Yo‘q'}",
            f"  - Kirish va reparse-point auditi: {'Muvaffaqiyatli' if accessible else access_err}",
            f"  - Etalon qamroviga mosligi: {'Mos keladi' if root_match else 'Mos emas (yangi etalon kerak)'}",
        ]
        self.security_diag_text.configure(state="normal")
        self.security_diag_text.insert("end", "\n" + "\n".join(report))
        self.security_diag_text.see("end")
        self.security_diag_text.configure(state="disabled")
        if accessible and not warning:
            messagebox.showinfo("Xavfsizlik auditi", "Tanlangan manzil xavfsizlik tekshiruvidan muvaffaqiyatli o‘tdi.", parent=self.root)
        else:
            messagebox.showwarning("Audit natijasi", warning or access_err or "Manzilda cheklov aniqlandi.", parent=self.root)

    # ---- Screen 6: Zaxira nusxalari ----
    def _refresh_backup_page(self, verified_map: dict[str, str] | None = None) -> None:
        if not hasattr(self, "backup_table"):
            return
        for item in self.backup_table.get_children():
            self.backup_table.delete(item)

        self.backup_path_label.config(text=f"Zaxira ombori: {self.backup_store.directory}")
        digest_to_files: dict[str, list[str]] = {}
        try:
            for row in self.database.get_all_baseline():
                digest_to_files.setdefault(str(row["sha256"]), []).append(str(row["path"]))
        except Exception:
            digest_to_files = {}

        entries: list[tuple[str, int, str]] = []
        total_size = 0
        if self.backup_store.directory.is_dir() and not has_reparse_component(self.backup_store.directory):
            for root_dir, dirs, files in os.walk(self.backup_store.directory, followlinks=False):
                root_path = Path(root_dir)
                dirs[:] = [d for d in dirs if not has_reparse_component(root_path / d)]
                for name in sorted(files):
                    if not name.endswith(".bin"):
                        continue
                    candidate = root_path / name
                    if has_reparse_component(candidate):
                        continue
                    try:
                        st = candidate.stat()
                    except OSError:
                        continue
                    total_size += st.st_size
                    mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                    entries.append((candidate.stem, st.st_size, mtime))

        self.bak_card_count.config(text=str(len(entries)), fg=self.ACCENT if entries else self.TEXT)
        self.bak_card_size.config(text=_format_size(total_size), fg=self.TEXT)

        if not entries:
            self.backup_table.insert("", "end", values=("—", "Zaxira omborida .bin fayllar hali mavjud emas", "—", "—", "—"), tags=("muted",))
            return

        for digest, size_bytes, mtime in entries:
            linked = ", ".join(digest_to_files.get(digest, [])) or "Joriy etalonda bog‘lanmagan"
            if verified_map and digest in verified_map:
                status_text = verified_map[digest]
                tag = "ok" if status_text == "SHA-256 tasdiqlandi" else "bad"
            else:
                status_text = "Saqlangan (tekshirish kutilmoqda)"
                tag = "muted"
            self.backup_table.insert("", "end", values=(digest, linked, _format_size(size_bytes), mtime, status_text), tags=(tag,))

    def _verify_all_backup_snapshots(self) -> None:
        digests: list[str] = []
        for item in self.backup_table.get_children():
            vals = self.backup_table.item(item, "values")
            if vals and vals[0] != "—":
                digests.append(str(vals[0]))
        if not digests:
            messagebox.showinfo("Zaxira bo‘sh", "Tekshirish uchun .bin zaxira nusxalari topilmadi.", parent=self.root)
            return
        self.status.set("Barcha .bin zaxira nusxalari SHA-256 bo‘yicha tekshirilmoqda…")

        def worker() -> None:
            results: dict[str, str] = {}
            bad_count = 0
            for digest in digests:
                ok = self.backup_store.has_snapshot(digest)
                results[digest] = "SHA-256 tasdiqlandi" if ok else "BUZILGAN / XATO"
                if not ok:
                    bad_count += 1

            def finish() -> None:
                self._refresh_backup_page(verified_map=results)
                self.bak_card_verified.config(
                    text="Barchasi yaxlit" if bad_count == 0 else f"{bad_count} ta xato",
                    fg=self.ACCENT if bad_count == 0 else self.RED,
                )
                self.status.set(f"Zaxira tekshiruvi tugadi: {len(digests)} ta nusxadan {bad_count} ta xato")

            self._safe_after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    def _prompt_backup_target_path(self, digest: str, candidates: list[str]) -> str | None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Qaysi faylni tiklashni tanlang")
        dialog.configure(bg=self.BG)
        dialog.transient(self.root)
        dialog.resizable(True, True)
        dialog.geometry("680x360")
        dialog.minsize(480, 280)

        chosen: dict[str, str | None] = {"path": None}
        wrap = tk.Frame(dialog, bg=self.BG, padx=16, pady=14)
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Bir xil SHA-256 xeshga ega bir nechta etalon fayli topildi",
            bg=self.BG,
            fg=self.TEXT,
            font=("Segoe UI Semibold", 11),
        ).pack(anchor="w")
        tk.Label(
            wrap,
            text=f"SHA-256: {digest}\nQayta tiklanadigan aniq fayl manzilini tanlang:",
            bg=self.BG,
            fg=self.MUTED,
            font=("Segoe UI", 9),
            justify="left",
        ).pack(anchor="w", pady=(4, 10))

        list_frame = tk.Frame(wrap, bg=self.PANEL, highlightbackground=self.BORDER, highlightthickness=1)
        list_frame.pack(fill="both", expand=True)
        listbox = tk.Listbox(
            list_frame,
            bg=Palette.CARD,
            fg=self.TEXT,
            selectbackground="#24476a",
            selectforeground="#ffffff",
            relief="flat",
            font=("Consolas", 9),
            activestyle="none",
        )
        y_scr = ttk.Scrollbar(list_frame, orient="vertical", command=listbox.yview)
        x_scr = ttk.Scrollbar(list_frame, orient="horizontal", command=listbox.xview)
        listbox.configure(yscrollcommand=y_scr.set, xscrollcommand=x_scr.set)
        listbox.grid(row=0, column=0, sticky="nsew")
        y_scr.grid(row=0, column=1, sticky="ns")
        x_scr.grid(row=1, column=0, sticky="ew")
        list_frame.grid_rowconfigure(0, weight=1)
        list_frame.grid_columnconfigure(0, weight=1)

        for item_path in candidates:
            listbox.insert("end", item_path)
        listbox.selection_set(0)
        listbox.activate(0)

        def confirm(_event=None) -> None:
            sel = listbox.curselection()
            if not sel:
                return
            chosen["path"] = str(listbox.get(sel[0]))
            dialog.destroy()

        def cancel(_event=None) -> None:
            chosen["path"] = None
            dialog.destroy()

        listbox.bind("<Double-1>", confirm)
        dialog.bind("<Return>", confirm)
        dialog.bind("<Escape>", cancel)

        btns = tk.Frame(wrap, bg=self.BG)
        btns.pack(fill="x", pady=(12, 0))
        ttk.Button(btns, text="Tanlangan faylni tiklash", style="Accent.TButton", command=confirm).pack(side="right")
        ttk.Button(btns, text="Bekor qilish", command=cancel).pack(side="right", padx=(0, 8))

        dialog.update_idletasks()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - dialog.winfo_width()) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - dialog.winfo_height()) // 2)
        dialog.geometry(f"+{x}+{y}")
        dialog.grab_set()
        listbox.focus_set()
        self.root.wait_window(dialog)
        return chosen["path"]

    def _restore_selected_backup_snapshot(self) -> None:
        selection = self.backup_table.selection()
        if not selection:
            messagebox.showinfo("Nusxa tanlanmagan", "Tiklash uchun jadvaldan zaxira nusxasini tanlang.", parent=self.root)
            return
        vals = self.backup_table.item(selection[0], "values")
        if not vals or vals[0] == "—":
            return
        digest = str(vals[0])
        try:
            matching = matching_baseline_paths(self.database.get_all_baseline(), digest)
        except Exception as exc:
            self._show_error(f"Etalon bazasini o‘qib bo‘lmadi: {exc}")
            return
        if not matching:
            messagebox.showwarning("Bog‘langan fayl yo‘q", "Bu zaxira nusxasi joriy etalondagi birorta faylga bog‘lanmagan.", parent=self.root)
            return
        if len(matching) == 1:
            target_path = matching[0]
        else:
            target_path = self._prompt_backup_target_path(digest, matching)
            if not target_path:
                return
        self._restore_baseline_path(target_path)

    # ---- Screen 7: Hisobotlar ----
    def _refresh_reports_page(self) -> None:
        if not hasattr(self, "reports_table"):
            return
        for item in self.reports_table.get_children():
            self.reports_table.delete(item)
        for child in self.report_bars_container.winfo_children():
            child.destroy()

        try:
            baseline_count = self.database.count_baseline()
        except Exception:
            baseline_count = None
        self.rep_card_baseline.config(
            text=str(baseline_count) if baseline_count is not None else "XATO",
            fg=self.ACCENT if baseline_count is not None else self.RED,
        )

        try:
            events = list(self.database.iter_events(batch_size=512))
        except Exception as exc:
            self.rep_card_total.config(text="XATO", fg=self.RED)
            self.rep_card_critical.config(text="—", fg=self.RED)
            self.rep_card_other.config(text="—", fg=self.MUTED)
            self.reports_table.insert("", "end", values=(f"Jurnal xatosi: {exc}", "JIDDIY", 0, "—"))
            return

        total = len(events)
        risk_counts: Counter[str] = Counter()
        type_counts: Counter[str] = Counter()
        type_latest: dict[str, str] = {}

        for event in events:
            etype = str(event.get("event_type") or "UNKNOWN")
            risk = classify_event_risk(etype)
            risk_counts[risk] += 1
            type_counts[etype] += 1
            if etype not in type_latest:
                type_latest[etype] = str(event.get("created_at") or "—")

        crit_high = risk_counts["KRITIK"] + risk_counts["YUQORI"]
        other = total - crit_high
        self.rep_card_total.config(text=str(total), fg=self.TEXT)
        self.rep_card_critical.config(text=str(crit_high), fg=self.RED if crit_high else self.ACCENT)
        self.rep_card_other.config(text=str(other), fg=Palette.YELLOW)

        for etype, count in type_counts.most_common():
            risk = classify_event_risk(etype)
            self.reports_table.insert(
                "", "end",
                values=(self._event_label(etype), self._risk_label(risk), count, type_latest.get(etype, "—")),
            )
        if not type_counts:
            self.reports_table.insert("", "end", values=("Hozircha hodisalar mavjud emas", "—", 0, "—"))

        max_risk = max(risk_counts.values(), default=1)
        for risk_key, title, bar_color in (
            ("KRITIK", "JIDDIY", Palette.RED),
            ("YUQORI", "YUQORI", "#ff9b72"),
            ("O'RTA", "O‘RTA", Palette.YELLOW),
            ("PAST", "PAST", Palette.ACCENT),
            ("NOMA'LUM", "ANIQLANMAGAN", Palette.MUTED),
        ):
            count = risk_counts[risk_key]
            row = tk.Frame(self.report_bars_container, bg=Palette.PANEL)
            row.pack(fill="x", pady=6)
            top_line = tk.Frame(row, bg=Palette.PANEL)
            top_line.pack(fill="x")
            tk.Label(top_line, text=title, bg=Palette.PANEL, fg=self.TEXT, font=("Segoe UI Semibold", 9)).pack(side="left")
            tk.Label(top_line, text=f"{count} ta", bg=Palette.PANEL, fg=bar_color, font=("Segoe UI Semibold", 9)).pack(side="right")
            track = tk.Frame(row, bg=Palette.PANEL_ALT, height=10)
            track.pack(fill="x", pady=(4, 0))
            track.pack_propagate(False)
            if count > 0:
                fill_frac = max(0.03, count / max_risk)
                tk.Frame(track, bg=bar_color, height=10).place(relx=0, rely=0, relwidth=fill_frac, relheight=1.0)

    # ---- Screen 8: Sozlamalar ----
    def _refresh_settings_page(self) -> None:
        if hasattr(self, "pref_debounce"):
            self.pref_debounce.set(str(self.preferences.debounce_seconds))
        if hasattr(self, "pref_cooldown"):
            self.pref_cooldown.set(str(self.preferences.alert_cooldown_seconds))
        if hasattr(self, "pref_event_limit"):
            self.pref_event_limit.set(str(self.preferences.event_display_limit))
        if hasattr(self, "pref_chunk_kb"):
            self.pref_chunk_kb.set(str(self.preferences.scan_chunk_size_kb))
        if hasattr(self, "pref_popup_enabled"):
            self.pref_popup_enabled.set(bool(self.preferences.popup_alerts_enabled))
        if not hasattr(self, "settings_path_labels"):
            return
        values = {
            "app_data": str(self.database.database_path.parent),
            "database": str(self.database.database_path),
            "key_path": str(self.database.integrity.key_path),
            "backups": str(self.backup_store.directory),
            "prefs": str(self.preferences_path),
            "worker_log": str(WORKER_LOG),
        }
        for key, text in values.items():
            if key in self.settings_path_labels:
                self.settings_path_labels[key].config(text=text)

    def _save_preferences_action(self) -> None:
        try:
            updated = AppPreferences(
                debounce_seconds=float(self.pref_debounce.get().strip()),
                alert_cooldown_seconds=float(self.pref_cooldown.get().strip()),
                event_display_limit=int(self.pref_event_limit.get().strip()),
                scan_chunk_size_kb=int(self.pref_chunk_kb.get().strip()),
                popup_alerts_enabled=bool(self.pref_popup_enabled.get()),
            ).normalized()
            saved = save_preferences(updated, self.preferences_path)
            self.preferences = saved
            self.alert_manager = AlertManager(cooldown_seconds=saved.alert_cooldown_seconds)
            self.pref_debounce.set(str(saved.debounce_seconds))
            self.pref_cooldown.set(str(saved.alert_cooldown_seconds))
            self.pref_event_limit.set(str(saved.event_display_limit))
            self.pref_chunk_kb.set(str(saved.scan_chunk_size_kb))
            self.pref_popup_enabled.set(saved.popup_alerts_enabled)
            self._refresh_all_views()
            self.status.set("Sozlamalar saqlandi va qo‘llandi")
            messagebox.showinfo(
                "Sozlamalar saqlandi",
                "Kuzatuv va interfeys sozlamalari saqlandi.\n"
                "(Agar oyna kuzatuvi hozir faol bo‘lsa, yangi debounce vaqti qayta ishga tushirishda qo‘llanadi.)",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Sozlamalarni saqlab bo‘lmadi: {exc}")

    def _reset_preferences_action(self) -> None:
        defaults = save_preferences(AppPreferences(), self.preferences_path)
        self.preferences = defaults
        self.alert_manager = AlertManager(cooldown_seconds=defaults.alert_cooldown_seconds)
        self.pref_debounce.set(str(defaults.debounce_seconds))
        self.pref_cooldown.set(str(defaults.alert_cooldown_seconds))
        self.pref_event_limit.set(str(defaults.event_display_limit))
        self.pref_chunk_kb.set(str(defaults.scan_chunk_size_kb))
        self.pref_popup_enabled.set(defaults.popup_alerts_enabled)
        self._refresh_all_views()
        self.status.set("Sozlamalar standart holatga qaytarildi")

    # ---- Metrics, Integrity, Backup Archives, Background, Autostart, Help ----
    def _refresh_views_for_background_events(self) -> None:
        if self._closing:
            return
        self._refresh_events()
        self._update_metrics()
        current_screen = getattr(self, "_current_screen", None)
        if current_screen == "reports":
            self._refresh_reports_page()
        elif current_screen == "monitor":
            self._refresh_worker_log_preview()

    def _dispatch_background_alerts(self, events: list[dict[str, Any]]) -> None:
        if self._closing or not self.preferences.popup_alerts_enabled:
            return
        self._ensure_event_sync_state()
        evaluated = []
        for event in events:
            alert = self.alert_manager.evaluate(event)
            if alert is not None:
                evaluated.append(alert)
        if not evaluated:
            return
        top_alert = max(
            evaluated,
            key=lambda item: (1 if item.severity == "KRITIK" else 0),
        )
        # Bir partiyada bir nechta bir xil darajadagi muhim hodisa bo'lsa eng so'nggisini tanlaymiz.
        for candidate in reversed(evaluated):
            if candidate.severity == top_alert.severity:
                top_alert = candidate
                break
        message = top_alert.message
        if len(evaluated) > 1:
            message += f"\n\n(Bir vaqtning o‘zida jami {len(evaluated)} ta muhim hodisa aniqlandi)"
        self._show_alert(top_alert.title, message, top_alert.severity)

    def _handle_poll_integrity_failure(
        self,
        reason: str,
        storage_hint: tuple[int, str | None, tuple[bool, int, int], tuple[tuple[bool, int, int], ...]] | None = None,
    ) -> None:
        if self._closing:
            return
        self._ensure_event_sync_state()
        if storage_hint is not None:
            self._last_seen_event_id, self._last_seen_event_anchor, self._last_event_guard_stat, self._last_event_storage_stat = storage_hint
        self._event_sync_initialized = True
        self._refresh_views_for_background_events()
        self.status.set(f"Xavfsizlik xatosi: nazorat jurnali yaxlitligi tasdiqlanmadi — {reason}")
        if not self._poll_journal_tamper_reported:
            self._poll_journal_tamper_reported = True
            if self.preferences.popup_alerts_enabled and not self._closing:
                alert = self.alert_manager.evaluate({
                    "event_type": "JOURNAL_INTEGRITY_ERROR",
                    "path": str(self.database.database_path),
                    "details": reason,
                })
                if alert is not None:
                    self._show_alert(alert.title, alert.message, alert.severity)

    def _poll_new_database_events(self) -> None:
        if self._closing:
            return
        self._ensure_event_sync_state()
        if not hasattr(self.database, "get_event_poll_hint") or not hasattr(self.database, "get_events_since_verified"):
            return
        try:
            max_id, anchor, guard_stat, storage_stat = self.database.get_event_poll_hint(timeout=0.25)
        except sqlite3.OperationalError:
            self.status.set("Ma’lumotlar bazasi band; hodisalar keyingi tekshiruvda yangilanadi")
            return
        except (PermissionError, OSError, ValueError) as exc:
            self._handle_poll_integrity_failure(str(exc))
            return

        current_hint = (max_id, anchor, guard_stat, storage_stat)
        previous_hint = (
            self._last_seen_event_id,
            self._last_seen_event_anchor,
            self._last_event_guard_stat,
            self._last_event_storage_stat,
        )
        if self._event_sync_initialized and current_hint == previous_hint:
            return

        try:
            verified_max_id, verified_anchor, new_events = self.database.get_events_since_verified(
                after_id=self._last_seen_event_id,
                limit=self.preferences.event_display_limit,
                timeout=0.5,
            )
        except sqlite3.OperationalError:
            self.status.set("Ma’lumotlar bazasi band; hodisalar keyingi tekshiruvda yangilanadi")
            return
        except PermissionError as exc:
            self._handle_poll_integrity_failure(str(exc), storage_hint=current_hint)
            return
        except Exception as exc:
            self.status.set(f"Yangi hodisalarni tekshirishda xato: {exc}")
            return

        self._last_seen_event_id = max(self._last_seen_event_id, int(verified_max_id))
        self._last_seen_event_anchor = verified_anchor
        self._last_event_guard_stat = guard_stat
        self._last_event_storage_stat = storage_stat
        self._event_sync_initialized = True
        self._poll_journal_tamper_reported = False

        unseen_events: list[dict[str, Any]] = []
        for ev in new_events:
            ev_id = int(ev.get("id") or 0)
            if ev_id > 0 and ev_id in self._handled_event_ids:
                continue
            if ev_id > 0:
                self._remember_handled_event_id(ev_id)
            unseen_events.append(ev)

        if not unseen_events or self._closing:
            return

        self._refresh_views_for_background_events()
        if len(unseen_events) == 1:
            latest = unseen_events[0]
            self.status.set(
                f"Fon kuzatuvida yangi hodisa: {self._event_label(str(latest.get('event_type') or 'UNKNOWN'))} — {latest.get('path') or ''}"
            )
        else:
            latest = unseen_events[-1]
            self.status.set(
                f"Fon kuzatuvida {len(unseen_events)} ta yangi hodisa aniqlandi (oxirgisi: {self._event_label(str(latest.get('event_type') or 'UNKNOWN'))})"
            )
        self._dispatch_background_alerts(unseen_events)

    def _poll_background_status(self) -> None:
        if self._closing:
            return
        self._ensure_event_sync_state()
        if self.monitor is not None:
            observer = self.monitor._observer
            if self.monitor._closed or observer is None or not observer.is_alive():
                self.monitor.stop()
                self.monitor = None
                self.metric_state.config(text="TO‘XTAGAN", fg=self.RED)
                self.mon_card_local.config(text="TO‘XTAGAN", fg=self.RED)
                if not self._local_monitor_failure_reported:
                    self._local_monitor_failure_reported = True
                    details = "Oyna ichidagi fayl kuzatuvi kutilmaganda to‘xtadi. Etalon va nazorat jurnali yaxlitligini tekshiring."
                    try:
                        err_event_id = self.database.add_event("ERROR", self.folder.get().strip() or "FIM", details=details)
                        self._mark_local_event_written(err_event_id)
                        self._refresh_all_views()
                    except Exception:
                        pass
                    messagebox.showwarning("Fayl kuzatuvi to‘xtadi", details, parent=self.root)
        try:
            active, pid = background_worker_status()
            if active:
                suffix = f" · PID {pid}" if pid else ""
                self.background_status.set(f"Fon kuzatuvi: FAOL{suffix}")
                self.background_status_label.config(fg=self.ACCENT)
                self.mon_card_bg.config(text=f"FAOL{suffix}", fg=self.ACCENT)
                self._background_was_active = True
                self._background_start_requested_at = None
                self._background_stop_requested = False
                self._background_failure_reported = False
            else:
                self.background_status.set("Fon kuzatuvi: O‘CHIQ")
                self.background_status_label.config(fg=self.MUTED)
                self.mon_card_bg.config(text="O‘chiq", fg=self.MUTED)
                if self._background_was_active:
                    self._background_was_active = False
                    if not self._background_stop_requested and not self._background_failure_reported:
                        self._background_failure_reported = True
                        reason = last_worker_error_line()
                        details = "Fon kuzatuvi kutilmaganda to‘xtadi. Fon qaydlarini tekshiring va etalon yaxlitligini tasdiqlang."
                        if reason:
                            details += f"\n\nOxirgi qayd: {reason}"
                        try:
                            err_event_id = self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                            self._mark_local_event_written(err_event_id)
                            self._refresh_all_views()
                        except Exception:
                            pass
                        messagebox.showwarning("Fon kuzatuvi to‘xtadi", details, parent=self.root)
                if (
                    self._background_start_requested_at is not None
                    and not self._background_stop_requested
                    and not self._background_failure_reported
                    and time.monotonic() - self._background_start_requested_at >= 10.0
                ):
                    self._background_start_requested_at = None
                    self._background_failure_reported = True
                    reason = last_worker_error_line()
                    details = "Fon kuzatuvi 10 soniya ichida ishga tushmadi. Fon qaydlarini tekshiring."
                    if reason:
                        details += f"\n\nOxirgi qayd: {reason}"
                    try:
                        err_event_id = self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                        self._mark_local_event_written(err_event_id)
                        self._refresh_all_views()
                    except Exception:
                        pass
                    messagebox.showwarning("Fon kuzatuvi ishga tushmadi", details, parent=self.root)
                self._background_stop_requested = False
        except Exception as exc:
            self.background_status.set("Fon kuzatuvi: HOLAT ANIQLANMADI")
            self.background_status_label.config(fg=Palette.YELLOW)
            self.mon_card_bg.config(text="Noma’lum", fg=Palette.YELLOW)
            self.status.set(f"Fon holatini tekshirishda xato: {exc}")
        if self._closing:
            return
        self._poll_new_database_events()
        if self._closing:
            return
        prev_poll_id = getattr(self, "_poll_after_id", None)
        pending_ids = getattr(self, "_pending_after_ids", None)
        if prev_poll_id is not None and isinstance(pending_ids, set) and prev_poll_id in pending_ids:
            pending_ids.discard(prev_poll_id)
            try:
                self.root.after_cancel(prev_poll_id)
            except (AttributeError, tk.TclError):
                pass
        self._poll_after_id = self._safe_after(3000, self._poll_background_status)

    def _update_metrics(self) -> None:
        try:
            baseline_count = self.database.count_baseline()
            baseline_valid = True
            self.metric_files.config(text=str(baseline_count), fg=self.TEXT)
        except Exception:
            baseline_valid = False
            self.metric_files.config(text="—", fg=self.RED)
        try:
            event_count = self.database.count_events()
            journal_valid = True
            self.metric_events.config(text=str(event_count), fg=self.TEXT)
        except Exception:
            journal_valid = False
            self.metric_events.config(text="XATO", fg=self.RED)
        valid = baseline_valid and journal_valid
        self.metric_integrity.config(text="Ishonchli" if valid else "XATO", fg=self.ACCENT if valid else self.RED)

        if hasattr(self, "dashboard_layer_labels"):
            try:
                key_ok = len(self.database.integrity._load_existing_key()) == 32
            except Exception:
                key_ok = False
            guard_ok = self.database._verify_event_guard()
            scope_type, scope_value = self._get_stored_baseline_scope()
            snap_count = 0
            if self.backup_store.directory.is_dir() and not has_reparse_component(self.backup_store.directory):
                for _r, _d, files in os.walk(self.backup_store.directory, followlinks=False):
                    snap_count += sum(1 for f in files if f.endswith(".bin"))

            self.dashboard_layer_labels["baseline_hmac"].config(
                text="Tasdiqlangan" if baseline_valid else "XATO",
                fg=self.ACCENT if baseline_valid else self.RED,
            )
            self.dashboard_layer_labels["event_chain"].config(
                text="Butun va himoyalangan" if (journal_valid and guard_ok) else "XATO",
                fg=self.ACCENT if (journal_valid and guard_ok) else self.RED,
            )
            self.dashboard_layer_labels["key_status"].config(
                text=("Windows DPAPI" if os.name == "nt" else "Kalit yaroqli") if key_ok else "Kalit xatosi",
                fg=self.ACCENT if key_ok else self.RED,
            )
            root_label = self._format_stored_scope_label(scope_type, scope_value, short=True)
            if len(root_label) > 28:
                root_label = root_label[:25] + "…"
            self.dashboard_layer_labels["baseline_root"].config(
                text=root_label,
                fg=self.TEXT if scope_type is not None else self.MUTED,
            )
            self.dashboard_layer_labels["backup_count"].config(
                text=f"{snap_count} ta .bin nusxa",
                fg=self.TEXT,
            )

    def _verify_integrity(self) -> None:
        try:
            baseline_count = self.database.count_baseline()
            baseline_valid = True
            self.metric_files.config(text=str(baseline_count), fg=self.TEXT)
        except Exception:
            baseline_valid = False
            self.metric_files.config(text="—", fg=self.RED)
        try:
            event_count = self.database.count_events()
            journal_valid = True
            self.metric_events.config(text=str(event_count), fg=self.TEXT)
        except Exception:
            journal_valid = False
            self.metric_events.config(text="XATO", fg=self.RED)
        self.metric_integrity.config(
            text="Ishonchli" if baseline_valid and journal_valid else "XATO",
            fg=self.ACCENT if baseline_valid and journal_valid else self.RED,
        )
        self._update_metrics()
        self._refresh_security_page()
        if baseline_valid and journal_valid:
            self.status.set("Etalon va nazorat jurnali yaxlitligi tasdiqlandi")
            messagebox.showinfo(
                "Yaxlitlik tasdiqlandi",
                "Etalon HMAC imzosi, nazorat jurnalining HMAC zanjiri va alohida himoya belgisi to‘g‘ri.",
                parent=self.root,
            )
        else:
            self.status.set("Yaxlitlik tekshiruvida xato aniqlandi")
            messagebox.showerror(
                "Yaxlitlik tasdiqlanmadi",
                "Etalon yoki nazorat jurnalining himoyasi tekshiruvdan o‘tmadi. Yangi etalon yaratish yoki kuzatuvni davom ettirishdan oldin muammoni tekshiring.",
                parent=self.root,
            )

    def _verify_secure_backup(self) -> None:
        source = filedialog.askopenfilename(
            title="Tekshiriladigan himoyalangan zaxira arxivini tanlang",
            filetypes=[("FIM himoyalangan zaxirasi", "*.fimbackup")],
            parent=self.root,
        )
        if not source:
            return
        try:
            payload = self.database.verify_secure_backup_bundle(source)
            self._record_ui_action(
                "BACKUP_VERIFIED", source,
                "Himoyalangan zaxira arxivining imzosi, xeshlari, DPAPI kaliti va ma’lumotlar bazasi tekshirildi",
            )
            created_at = str(payload.get("created_at") or "Noma’lum")
            original_path = str(payload.get("original_database_path") or "Manzil ko‘rsatilmagan")
            file_count = len(payload.get("files", {}))
            messagebox.showinfo(
                "Zaxira arxivi ishonchli",
                f"Arxivning barcha tekshiruvlari muvaffaqiyatli o‘tdi.\n\n"
                f"Yaratilgan vaqt: {created_at}\n"
                f"Arxiv fayllari: {file_count} ta\n"
                f"Asl ma’lumotlar bazasi: {original_path}",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Zaxira arxivi ishonchli emas yoki tekshirib bo‘lmadi: {exc}")

    def _export_secure_backup(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Himoyalangan zaxira nusxasini saqlash",
            defaultextension=".fimbackup",
            filetypes=[("FIM himoyalangan zaxirasi", "*.fimbackup")],
            initialfile="Integrex-himoyalangan-zaxira.fimbackup",
            parent=self.root,
        )
        if not destination:
            return
        try:
            archive = self.database.export_secure_backup(destination)
            self._record_ui_action(
                "BACKUP_EXPORTED", str(archive),
                "Ma’lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisi alohida arxivga saqlandi",
            )
            messagebox.showinfo(
                "Himoyalangan zaxira tayyor",
                f"Zaxira arxivi saqlandi:\n{archive}\n\nArxivni faqat shu Windows foydalanuvchisi ochishi mumkin.",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Himoyalangan zaxira yaratilmadi: {exc}")

    def _export(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Hisobotni saqlash",
            defaultextension=".csv",
            filetypes=[("Jadval fayli (CSV)", "*.csv")],
            initialfile="xavfsizlik_hisoboti.csv",
            parent=self.root,
        )
        if destination:
            try:
                ReportExporter(self.database).export_csv(destination)
                messagebox.showinfo("Hisobot tayyor", f"Hisobot saqlandi:\n{destination}", parent=self.root)
            except Exception as exc:
                self._show_error(str(exc))

    def _show_error(self, error: str) -> None:
        self.status.set("Xatolik yuz berdi")
        messagebox.showerror("Dastur xatoligi", error, parent=self.root)

    def _start_background(self) -> None:
        target_mode, target_value = self._resolve_ui_target_selection()
        if target_mode is None or target_value is None:
            messagebox.showinfo("Manzil tanlanmagan", "Avval kuzatiladigan fayl yoki jildni tanlang.", parent=self.root)
            return
        if target_mode == "files":
            selected_paths = list(target_value)  # type: ignore[arg-type]
            for file_path in selected_paths:
                warning = protected_path_warning(file_path)
                if warning:
                    messagebox.showwarning("Administrator ruxsati kerak", warning, parent=self.root)
                    return
            accessible, access_error = check_targets_access(selected_paths, allow_missing=True)
            if not accessible:
                messagebox.showwarning("Faylga kirish imkoni yo‘q", access_error or "Tanlangan fayllarni o‘qib bo‘lmadi.", parent=self.root)
                return
            worker_target = FILES_SCOPE_SENTINEL
            audit_target = self._format_files_summary(selected_paths)
        else:
            folder = str(target_value)
            warning = protected_path_warning(folder)
            if warning:
                messagebox.showwarning("Administrator ruxsati kerak", warning, parent=self.root)
                return
            accessible, access_error = check_directory_access(folder)
            if not accessible:
                messagebox.showwarning("Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.", parent=self.root)
                return
            worker_target = folder
            audit_target = folder
        ok, message = start_background_worker(worker_target)
        if ok:
            self._background_stop_requested = False
            self._background_failure_reported = False
            self._background_start_requested_at = time.monotonic()
            self._record_ui_action("BACKGROUND_START_REQUESTED", audit_target, "Alohida fon kuzatuvini ishga tushirish buyrug‘i yuborildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon kuzatuvi", message, parent=self.root)

    def _stop_background(self) -> None:
        ok, message = stop_background_worker()
        if ok:
            self._background_stop_requested = True
            self._background_start_requested_at = None
            self._record_ui_action("BACKGROUND_STOP_REQUESTED", self.folder.get().strip() or "FIM", "Fon kuzatuviga to‘xtash buyrug‘i yuborildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon kuzatuvi", message, parent=self.root)

    def _install_autostart(self) -> None:
        target_mode, target_value = self._resolve_ui_target_selection()
        if target_mode is None or target_value is None:
            messagebox.showinfo("Manzil tanlanmagan", "Avval kuzatiladigan fayl yoki jildni tanlang.", parent=self.root)
            return
        if target_mode == "files":
            selected_paths = list(target_value)  # type: ignore[arg-type]
            if not self.database.verify_baseline_integrity() or not self.database.verify_baseline_targets(selected_paths):
                messagebox.showwarning("Etalon mos emas", "Avval aynan shu tanlangan fayllar uchun to‘liq etalon yarating.", parent=self.root)
                return
            scheduler_arg = FILES_SCOPE_SENTINEL
            audit_target = self._format_files_summary(selected_paths)
        else:
            folder = str(target_value)
            if not self.database.verify_baseline_integrity() or not self.database.verify_baseline_root(folder):
                messagebox.showwarning("Etalon mos emas", "Avval aynan shu jild uchun to‘liq etalon yarating.", parent=self.root)
                return
            scheduler_arg = folder
            audit_target = folder
        ok, message = install_logon_task(scheduler_arg)
        if ok:
            self._record_ui_action("AUTOSTART_ENABLED", audit_target, "Windows tizimiga kirishda avtomatik boshlash vazifasi yaratildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boshlash", message, parent=self.root)

    def _remove_autostart(self) -> None:
        ok, message = remove_logon_task()
        if ok:
            self._record_ui_action("AUTOSTART_DISABLED", self.folder.get().strip() or "FIM", "Avtomatik boshlash vazifasi olib tashlandi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boshlash", message, parent=self.root)

    def _open_worker_log(self) -> None:
        if not WORKER_LOG.is_file():
            messagebox.showinfo("Fon qaydlari", "Hozircha fon kuzatuvi qaydlar fayli yaratilmagan.", parent=self.root)
            return
        if has_reparse_component(WORKER_LOG):
            messagebox.showerror(
                "Xavfsizlik cheklovi",
                "worker.log fayli ramziy havola yoki maxsus yo‘naltirilgan manzilda joylashgan; ochish rad etildi.",
                parent=self.root,
            )
            return
        if os.name != "nt":
            self.show_screen("monitor")
            self._refresh_worker_log_preview()
            return
        try:
            os.startfile(str(WORKER_LOG))
        except (AttributeError, OSError) as exc:
            self._show_error(f"Fon qaydlarini ochib bo‘lmadi: {exc}")

    def _show_help(self) -> None:
        """Dastur ichidagi batafsil, bo‘limlarga ajratilgan o‘zbekcha qo‘llanma."""
        window = tk.Toplevel(self.root)
        window.title("Foydalanish qo‘llanmasi — Integrex (FIM)")
        screen_w = max(800, int(self.root.winfo_screenwidth() or 1366))
        screen_h = max(600, int(self.root.winfo_screenheight() or 768))
        win_w = min(1000, max(760, int(screen_w * 0.84)))
        win_h = min(680, max(520, int(screen_h * 0.82)))
        min_w = min(760, max(640, int(screen_w * 0.60)))
        min_h = min(520, max(440, int(screen_h * 0.60)))
        window.geometry(f"{win_w}x{win_h}")
        window.minsize(min_w, min_h)
        window.configure(bg=self.BG)
        window.transient(self.root)
        window.update_idletasks()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - window.winfo_width()) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - window.winfo_height()) // 2)
        window.geometry(f"+{x}+{y}")
        window.lift()
        window.focus_set()

        hero = tk.Frame(window, bg="#123b38", padx=24, pady=18)
        hero.pack(fill="x", padx=18, pady=(18, 12))
        tk.Label(hero, text="INTEGRIX (FIM)  /  FOYDALANISH QO‘LLANMASI", bg="#123b38", fg=self.ACCENT, font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(hero, text="Fayllaringiz yaxlitligini nazorat qiling", bg="#123b38", fg="#ffffff", font=("Segoe UI Semibold", 20)).pack(anchor="w", pady=(6, 4))
        hero_sub = tk.Label(
            hero, text="9 ta ekran, tugmalar izohi, xavfsizlik tavsiyalari va klaviatura yorliqlari.",
            bg="#123b38", fg="#c3d9d5", font=("Segoe UI", 9), wraplength=win_w - 88, justify="left",
        )
        hero_sub.pack(anchor="w", fill="x")
        hero.bind("<Configure>", lambda e: hero_sub.configure(wraplength=max(320, e.width - 48)))

        body = tk.Frame(window, bg=self.BG)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)

        pages = [
            ("Boshlash", [
                ("Dastur nima qiladi?",
                 "Integrex (FIM) tanlangan bitta fayl, bir nechta fayl yoki butun jilddagi fayllarni tekshiradi, ularning SHA-256 xeshlarini etalon sifatida saqlaydi va keyingi o‘zgarishlarni aniqlaydi. Fayl o‘zgartirilsa, o‘chirilsa yoki yangi fayl qo‘shilsa, hodisa HMAC bilan imzolangan nazorat jurnaliga yoziladi."),
                ("1-qadam — fayl yoki jild tanlash",
                 "«Bitta fayl…», «Bir nechta fayl…» yoki «Jildni tanlash» tugmalaridan birini bosib kuzatmoqchi bo‘lgan manzilni belgilang."),
                ("2-qadam — etalon yaratish (F2)",
                 "«Etalon yaratish» tugmasini bosing. Dastur tanlangan fayllarning SHA-256 xeshini hisoblaydi va tiklash uchun zaxira omboriga saqlaydi."),
                ("3-qadam — kuzatuvni boshlash (F6)",
                 "«Kuzatuvni boshlash» tugmasini bosing. Oyna ochiq turganida haqiqiy vaqtda kuzatuv ishlaydi; yopilgandan keyin ham davom etishi uchun fon kuzatuvidan foydalaning (F7)."),
            ]),
            ("9 ta ekran", [
                ("1. Boshqaruv paneli (Alt+1)", "Asosiy ko‘rsatkichlar, jild tanlash, etalon va kuzatuvni tezkor boshqarish."),
                ("2. Real vaqt monitoringi (Alt+2)", "Oyna va fon kuzatuvi holati, jonli hodisalar oqimi hamda worker.log qaydlari."),
                ("3. Fayllar va papkalar (Alt+3)", "Etalon bazasidagi fayllar, disk bilan real solishtirish va tanlangan faylni tiklash."),
                ("4. Hodisalar jurnali (Alt+4)", "Qidiruv, xavf darajasi filtrlari, batafsil dalillar va CSV eksport."),
                ("5. Xavfsizlik markazi (Alt+5)", "Etalon HMAC, jurnal zanjiri, guard, DPAPI kaliti va katalog ruxsat auditi."),
                ("6. Zaxira nusxalari (Alt+6)", "SHA-256 .bin ombori tekshiruvi hamda .fimbackup arxivlarini yaratish/tekshirish."),
                ("7. Hisobotlar (Alt+7)", "Hodisalar statistikasi, xavf darajasi taqsimoti va UTF-8 CSV eksporti."),
                ("8. Sozlamalar (Alt+8)", "Debounce, cooldown, jurnal limiti, bufer hajmi, Windows avtomatik boshlash va saqlash manzillari."),
                ("9. Dastur haqida (Alt+9)", "Versiya, algoritmlar, qurilma muhiti va hujjatlar."),
            ]),
            ("Tiklash va Zaxira", [
                ("Faylni tiklash (Ctrl+R)",
                 "Hodisalar jurnali yoki Fayllar ekranidan o‘zgargan/o‘chirilgan faylni tanlab tiklashingiz mumkin. Tiklash faqat kuzatilayotgan jild ichiga va foydalanuvchi tasdig‘idan so‘ng bajariladi."),
                ("Himoyalangan .fimbackup arxivi (Ctrl+Shift+B / F9)",
                 "Ma’lumotlar bazasi, Windows DPAPI kaliti va jurnal himoya belgisini bitta imzolangan arxivga saqlaydi. Uni faqat ayni Windows foydalanuvchisi ochishi va tekshirishi mumkin."),
            ]),
            ("Tezkor tugmalar", [
                ("F1", "Qo‘llanmani ochish"),
                ("F2 / Ctrl+Shift+S", "Etalon yaratish"),
                ("F5", "Barcha ekranlarni yangilash"),
                ("F6 / Shift+F6", "Oyna kuzatuvini boshlash / to‘xtatish"),
                ("F7 / Shift+F7", "Fon kuzatuvini boshlash / to‘xtatish"),
                ("F8", "Yaxlitlikni tekshirish"),
                ("F9", ".fimbackup arxivini tekshirish"),
                ("Ctrl+F / Ctrl+L", "Hodisalarni izlash maydoniga o‘tish"),
                ("Ctrl+E", "CSV hisobotini eksport qilish"),
                ("Ctrl+R", "Tanlangan hodisa bo‘yicha faylni tiklash"),
                ("Ctrl+C / Ctrl+Shift+C", "Fayl manzili / SHA-256 xeshidan nusxa olish"),
                ("Ctrl+Shift+B", "Himoyalangan zaxira arxivini saqlash"),
                ("Alt+1 .. Alt+9", "9 ta ekran o‘rtasida tezkor almashish"),
                ("Esc", "Hodisalar filtrini tozalash"),
            ]),
        ]

        for page_title, sections in pages:
            page = tk.Frame(notebook, bg=self.PANEL)
            notebook.add(page, text=page_title)
            text_frame = tk.Frame(page, bg=self.PANEL)
            text_frame.pack(fill="both", expand=True, padx=12, pady=12)
            content = tk.Text(
                text_frame, wrap="word", bg=self.PANEL, fg=self.TEXT,
                insertbackground=self.TEXT, relief="flat", bd=0,
                padx=18, pady=15, spacing1=3, spacing3=8,
                font=("Segoe UI", 10), cursor="arrow",
                selectbackground="#24476a", selectforeground="#ffffff",
            )
            scroll = ttk.Scrollbar(text_frame, orient="vertical", command=content.yview)
            content.configure(yscrollcommand=scroll.set)
            content.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")
            content.tag_configure("heading", font=("Segoe UI Semibold", 12), foreground=self.ACCENT, spacing1=10, spacing3=4)
            content.tag_configure("body", font=("Segoe UI", 10), foreground=self.TEXT, lmargin1=8, lmargin2=8, spacing3=8)
            for heading, paragraph in sections:
                content.insert("end", heading + "\n", "heading")
                content.insert("end", paragraph + "\n\n", "body")
            content.configure(state="disabled")

        footer = tk.Frame(window, bg=self.BG)
        footer.pack(fill="x", padx=18, pady=(0, 16))
        tk.Label(footer, text="Qo‘llanmani istalgan vaqtda F1 tugmasi orqali ochishingiz mumkin.", bg=self.BG, fg=self.MUTED, font=("Segoe UI", 9)).pack(side="left")
        ttk.Button(footer, text="Yopish", command=window.destroy).pack(side="right")

    def _on_close(self) -> None:
        self._closing = True
        if self._poll_after_id is not None:
            self._pending_after_ids.add(self._poll_after_id)
            self._poll_after_id = None
        for after_id in list(self._pending_after_ids):
            try:
                self.root.after_cancel(after_id)
            except tk.TclError:
                pass
        self._pending_after_ids.clear()
        if self._active_alert is not None:
            try:
                if self._active_alert.winfo_exists():
                    self._active_alert.destroy()
            except tk.TclError:
                pass
            self._active_alert = None
        self._stop_monitor()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()

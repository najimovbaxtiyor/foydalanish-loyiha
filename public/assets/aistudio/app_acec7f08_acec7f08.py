"""Zamonaviy, özbekça FIM boşqaruv paneli — Tkinter/ttk."""
from __future__ import annotations

import getpass
import os
import socket
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from fim_app.core.monitor import FileMonitor
from fim_app.core.scanner import scan_directory_detailed
from fim_app.core.hash_engine import calculate_sha256
from fim_app.core.risk import classify_event_risk
from fim_app.core.alerts import AlertManager
from fim_app.core.backups import BackupStore
from fim_app.reports.exporter import ReportExporter
from fim_app.storage.database import Database
from fim_app.security.windows import check_directory_access, protected_path_warning
from fim_app.background import (
    start_background_worker, stop_background_worker,
    background_worker_status, WORKER_LOG,
)
from fim_app.security.scheduler import install_logon_task, remove_logon_task


class FIMDashboard:
    BG = "#0b1220"
    PANEL = "#111c2e"
    PANEL_ALT = "#16243a"
    BORDER = "#26364d"
    TEXT = "#e5edf7"
    MUTED = "#8fa3bd"
    ACCENT = "#36c7a0"
    RED = "#ff657a"

    def __init__(self, database: Database) -> None:
        self.database = database
        self.root = tk.Tk()
        self.root.title("FIM | Fayl yaxlitligi nazorati")
        self.root.geometry("1380x900")
        self.root.minsize(1080, 720)
        self.root.configure(bg=self.BG)
        self.folder = tk.StringVar(value="")
        self.status = tk.StringVar(value="Tayyor — kuzatiş uçun jild tanlang")
        self.monitor: FileMonitor | None = None
        self.alert_manager = AlertManager(cooldown_seconds=30.0)
        self.backup_store = BackupStore()
        self._event_rows: dict[int, dict[str, object]] = {}
        self._active_alert: tk.Toplevel | None = None
        self.background_status = tk.StringVar(value="Fon kuzatuvi: tekşirilmoqda")
        self._background_was_active = False
        self._background_stop_requested = False
        self._background_failure_reported = False
        self._background_start_requested_at: float | None = None
        self._local_monitor_failure_reported = False
        self._build_styles()
        self._build_layout()
        self._refresh_events()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(1200, self._poll_background_status)

    def _build_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10), background=self.BG, foreground=self.TEXT)
        style.configure("Treeview", background=self.PANEL, fieldbackground=self.PANEL,
                        foreground=self.TEXT, rowheight=36, borderwidth=0,
                        font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background=self.PANEL_ALT, foreground=self.MUTED,
                        font=("Segoe UI Semibold", 9), relief="flat", padding=(12, 11))
        style.map("Treeview", background=[("selected", "#24476a")],
                  foreground=[("selected", "#ffffff")])
        style.configure("TButton", padding=(14, 10), background=self.PANEL_ALT,
                        foreground=self.TEXT, borderwidth=0, focusthickness=0,
                        font=("Segoe UI Semibold", 9))
        style.map("TButton", background=[("active", "#263b58"), ("disabled", "#172235")],
                  foreground=[("disabled", "#64748b")])
        style.configure("Accent.TButton", background=self.ACCENT, foreground="#071711",
                        font=("Segoe UI Semibold", 9), padding=(16, 10))
        style.map("Accent.TButton", background=[("active", "#55d9b5")])
        style.configure("Danger.TButton", background="#422333", foreground="#ff9aaa",
                        font=("Segoe UI Semibold", 9), padding=(14, 10))
        style.map("Danger.TButton", background=[("active", "#5a2b3e")])
        style.configure("TEntry", fieldbackground=self.PANEL_ALT, foreground=self.TEXT,
                        insertcolor=self.TEXT, padding=10, borderwidth=0)
        style.configure("Vertical.TScrollbar", background=self.PANEL_ALT,
                        troughcolor=self.PANEL, bordercolor=self.PANEL, arrowcolor=self.MUTED)
        style.configure("Horizontal.TScrollbar", background=self.PANEL_ALT,
                        troughcolor=self.PANEL, bordercolor=self.PANEL, arrowcolor=self.MUTED)
        style.configure("TNotebook", background=self.BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=self.PANEL_ALT, foreground=self.MUTED,
                        padding=(13, 9), font=("Segoe UI Semibold", 9))
        style.map("TNotebook.Tab",
                  background=[("selected", self.PANEL), ("active", "#20334c")],
                  foreground=[("selected", self.ACCENT), ("active", self.TEXT)])

    def _build_layout(self) -> None:
        # Main shell
        shell = tk.Frame(self.root, bg=self.BG)
        shell.pack(fill="both", expand=True, padx=26, pady=22)

        # Brand / top bar
        header = tk.Frame(shell, bg=self.BG)
        header.pack(fill="x", pady=(0, 20))
        brand = tk.Frame(header, bg=self.BG)
        brand.pack(side="left", fill="y")
        mark = tk.Frame(brand, bg="#123b38", width=48, height=48)
        mark.pack(side="left", padx=(0, 13))
        mark.pack_propagate(False)
        tk.Label(mark, text="F", bg="#123b38", fg=self.ACCENT,
                 font=("Segoe UI Semibold", 25)).pack(expand=True)
        name_block = tk.Frame(brand, bg=self.BG)
        name_block.pack(side="left", anchor="w")
        tk.Label(name_block, text="FAYL YAXLITLIGI NAZORATI", bg=self.BG, fg=self.TEXT,
                 font=("Segoe UI Semibold", 17)).pack(anchor="w")
        tk.Label(name_block, text="Fayllar yaxlitligini kuzatiş  /  SHA-256",
                 bg=self.BG, fg=self.MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 0))
        top_right = tk.Frame(header, bg=self.BG)
        top_right.pack(side="right", anchor="center")
        tk.Label(top_right, text="●  WINDOWS 11 MUHITI", bg=self.BG, fg=self.ACCENT,
                 font=("Segoe UI Semibold", 9)).pack(side="right", padx=(12, 0))
        tk.Label(top_right, text="MAHALLIY HIMOYA", bg=self.PANEL_ALT, fg=self.MUTED,
                 padx=12, pady=7, font=("Segoe UI Semibold", 8)).pack(side="right")
        help_area = tk.Frame(top_right, bg=self.BG)
        help_area.pack(side="right", padx=(0, 10))
        help_circle = tk.Canvas(
            help_area, width=42, height=42, bg=self.BG,
            highlightthickness=0, cursor="hand2", takefocus=True,
        )
        help_circle.pack(side="left")
        help_shape = help_circle.create_oval(
            2, 2, 40, 40, fill=self.PANEL_ALT, outline=self.BORDER, width=1
        )
        help_text = help_circle.create_text(
            21, 20, text="?", fill=self.ACCENT,
            font=("Segoe UI Semibold", 18),
        )
        help_circle.bind("<Button-1>", lambda _event: self._show_help())
        help_circle.bind("<Return>", lambda _event: self._show_help())
        help_circle.bind("<space>", lambda _event: self._show_help())
        help_circle.bind("<Enter>", lambda _event: help_circle.itemconfigure(help_shape, fill="#1d344b"))
        help_circle.bind("<Leave>", lambda _event: help_circle.itemconfigure(help_shape, fill=self.PANEL_ALT))
        tk.Label(help_area, text="Yordam  ·  F1", bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 8)).pack(side="left", padx=(5, 0))

        # Metric cards
        cards = tk.Frame(shell, bg=self.BG)
        cards.pack(fill="x", pady=(0, 18))
        for column in range(4):
            cards.grid_columnconfigure(column, weight=1, uniform="metric")
        self.metric_files = self._metric(cards, "ETALON FAYLLAR", "0", "ETALON", self.ACCENT, 0)
        self.metric_events = self._metric(cards, "JAMI HODISALAR", "0", "NAZORAT JURNALI", "#75a7ff", 1)
        self.metric_integrity = self._metric(cards, "BAZA YAXLITLIGI", "Tekşirilmagan", "HMAC-SHA256", "#e8bd62", 2)
        self.metric_state = self._metric(cards, "KUZATUV HOLATI", "Öçiq", "HAQIQIY VAQT", "#b69cff", 3)

        # Folder and action panel
        controls = tk.Frame(shell, bg=self.PANEL, highlightbackground=self.BORDER,
                            highlightthickness=1)
        controls.pack(fill="x", pady=(0, 18))
        control_head = tk.Frame(controls, bg=self.PANEL)
        control_head.pack(fill="x", padx=18, pady=(16, 10))
        tk.Label(control_head, text="KUZATUVNI BOŞQARIŞ", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI Semibold", 10)).pack(side="left")
        tk.Label(control_head, text="1. JILD TANLANG   2. ETALON YARATING   3. KUZATUVNI BOŞLANG",
                 bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI", 8)).pack(side="right")
        path_row = tk.Frame(controls, bg=self.PANEL)
        path_row.pack(fill="x", padx=18, pady=(0, 12))
        tk.Label(path_row, text="JILD MANZILI", bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(side="left", padx=(0, 12))
        ttk.Entry(path_row, textvariable=self.folder).pack(side="left", fill="x", expand=True)
        ttk.Button(path_row, text="Jildni tanlaş  ↗", command=self._choose_folder).pack(side="left", padx=(9, 0))

        actions = tk.Frame(controls, bg=self.PANEL)
        actions.pack(fill="x", padx=18, pady=(0, 14))
        ttk.Button(actions, text="①  Etalon yaratiş", style="Accent.TButton",
                   command=self._scan_baseline).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="▶  Kuzatuvni boşlaş",
                   command=self._start_monitor).pack(side="left", padx=4)
        ttk.Button(actions, text="■  Kuzatuvni töxtatiş", style="Danger.TButton",
                   command=self._stop_monitor).pack(side="left", padx=4)
        ttk.Separator(controls, orient="horizontal").pack(fill="x", padx=18, pady=(0, 12))
        background_head = tk.Frame(controls, bg=self.PANEL)
        background_head.pack(fill="x", padx=18, pady=(0, 8))
        tk.Label(background_head, text="FONDA KUZATIŞ VA AVTOMATLAŞTIRIŞ",
                 bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(side="left")
        background_line = tk.Frame(controls, bg=self.PANEL)
        background_line.pack(fill="x", padx=18, pady=(0, 16))
        ttk.Button(background_line, text="Fon kuzatuvini boşlaş",
                   command=self._start_background).pack(side="left", padx=(0, 7))
        ttk.Button(background_line, text="Fon kuzatuvini töxtatiş",
                   style="Danger.TButton", command=self._stop_background).pack(side="left", padx=7)
        ttk.Button(background_line, text="Windows bilan avtomatik boşlaş +",
                   command=self._install_autostart).pack(side="left", padx=7)
        ttk.Button(background_line, text="Avtomatik boşlaşni öçiriş",
                   command=self._remove_autostart).pack(side="left", padx=7)
        ttk.Button(background_line, text="Fon qaydlarini oçiş ↗",
                   command=self._open_worker_log).pack(side="right")

        backup_line = tk.Frame(controls, bg=self.PANEL)
        backup_line.pack(fill="x", padx=18, pady=(0, 14))
        ttk.Button(
            backup_line, text="Himoyalangan baza nusxasini saqlaş",
            command=self._export_secure_backup,
        ).pack(side="left")
        ttk.Button(
            backup_line, text="Yaxlitlikni tekşirish",
            command=self._verify_integrity,
        ).pack(side="right")
        ttk.Button(
            backup_line, text="Zaxira arxivini tekşirish",
            command=self._verify_secure_backup,
        ).pack(side="right", padx=(0, 8))
        tk.Label(
            backup_line,
            text="Ma'lumotlar bazasi + DPAPI kaliti + jurnal himoya belgisi",
            bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 8),
        ).pack(side="left", padx=(12, 0))

        # Audit log panel
        section = tk.Frame(shell, bg=self.PANEL, highlightbackground=self.BORDER,
                           highlightthickness=1)
        section.pack(fill="both", expand=True)
        log_header = tk.Frame(section, bg=self.PANEL)
        log_header.pack(fill="x", padx=17, pady=(15, 12))
        title_group = tk.Frame(log_header, bg=self.PANEL)
        title_group.pack(side="left")
        tk.Label(title_group, text="XAVFSIZLIK HODISALARI", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI Semibold", 11)).pack(anchor="w")
        tk.Label(title_group, text="Tizimda aniqlangan sönggi özgarişlar",
                 bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(3, 0))
        tools = tk.Frame(log_header, bg=self.PANEL)
        tools.pack(side="right")
        self.event_search = tk.StringVar(value="")
        self.risk_filter = tk.StringVar(value="Barça darajalar")
        search = ttk.Entry(tools, textvariable=self.event_search, width=25)
        self.search_entry = search
        search.pack(side="left", padx=(0, 8))
        search.insert(0, "Hodisani izlaş...")
        search.bind("<FocusIn>", lambda _event: search.delete(0, "end")
                    if search.get() == "Hodisani izlaş..." else None)
        search.bind("<KeyRelease>", lambda _event: self._refresh_events())
        risk_select = ttk.Combobox(
            tools, textvariable=self.risk_filter, state="readonly", width=14,
            values=("Barça darajalar", "JIDDIY", "YUQORI", "ÖRTA", "PAST", "ANIQLANMAGAN")
        )
        risk_select.pack(side="left", padx=(0, 7))
        risk_select.bind("<<ComboboxSelected>>", lambda _event: self._refresh_events())
        ttk.Button(tools, text="Qayta yuklaş", command=self._refresh_events).pack(side="left", padx=(0, 7))
        ttk.Button(tools, text="Tanlangan faylni tiklaş", command=self._restore_selected_event).pack(side="left", padx=(0, 7))
        ttk.Button(tools, text="Jadval hisobotini saqlaş", command=self._export).pack(side="left")

        table_wrap = tk.Frame(section, bg=self.PANEL)
        table_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        columns = ("event_id", "time", "type", "risk", "path", "haş")
        self.table = ttk.Treeview(table_wrap, columns=columns, show="headings",
                                  selectmode="browse")
        headings = [
            ("event_id", "RAQAM", 0), ("time", "SANA VA VAQT", 150), ("type", "HODISA TURI", 145),
            ("risk", "XAVF DARAJASI", 115), ("path", "FAYL MANZILI", 480),
            ("haş", "SHA-256", 260)
        ]
        for column, title, width in headings:
            self.table.heading(column, text=title)
            self.table.column(column, width=width, minwidth=0 if column == "event_id" else (85 if column != "path" else 180),
                              anchor="w", stretch=column == "path")
        y_scroll = ttk.Scrollbar(table_wrap, orient="vertical", command=self.table.yview)
        x_scroll = ttk.Scrollbar(table_wrap, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_wrap.grid_rowconfigure(0, weight=1)
        table_wrap.grid_columnconfigure(0, weight=1)
        self.table.tag_configure("critical", foreground="#ff7188", background="#281b2a")
        self.table.tag_configure("high", foreground="#ff9b72")
        self.table.tag_configure("medium", foreground="#e8bd62")
        self.table.tag_configure("low", foreground=self.ACCENT)
        self.table.tag_configure("unknown", foreground=self.MUTED)
        self.table.bind("<Double-1>", self._show_selected_event)
        self.table.bind("<Button-3>", self._show_event_context_menu)
        self.root.bind("<F1>", lambda _event: self._show_help())
        self.root.bind("<F2>", lambda _event: self._scan_baseline())
        self.root.bind("<F5>", lambda _event: self._refresh_events())
        self.root.bind("<F6>", lambda _event: self._start_monitor())
        self.root.bind("<Shift-F6>", lambda _event: self._stop_monitor())
        self.root.bind("<F7>", lambda _event: self._start_background())
        self.root.bind("<Shift-F7>", lambda _event: self._stop_background())
        self.root.bind("<F8>", lambda _event: self._verify_integrity())
        self.root.bind("<F9>", lambda _event: self._verify_secure_backup())
        self.root.bind("<Control-f>", lambda _event: search.focus_set())
        self.root.bind("<Control-l>", lambda _event: search.focus_set())
        self.root.bind("<Control-a>", self._select_all_search)
        self.root.bind("<Control-e>", lambda _event: self._export())
        self.root.bind("<Control-r>", lambda event: self._shortcut_if_not_typing(event, self._restore_selected_event))
        self.root.bind("<Control-c>", self._copy_path_shortcut)
        self.root.bind("<Control-Shift-C>", self._copy_hash_shortcut)
        self.root.bind("<Control-Shift-S>", lambda event: self._shortcut_if_not_typing(event, self._scan_baseline))
        self.root.bind("<Control-Shift-B>", lambda event: self._shortcut_if_not_typing(event, self._export_secure_backup))
        self.root.bind("<Escape>", lambda _event: self._clear_event_filters())

        # Bottom status strip
        footer = tk.Frame(shell, bg=self.BG)
        footer.pack(fill="x", pady=(12, 0))
        self.status_dot = tk.Label(footer, text="●", bg=self.BG, fg=self.ACCENT,
                                   font=("Segoe UI", 9))
        self.status_dot.pack(side="left", padx=(1, 7))
        tk.Label(footer, textvariable=self.status, bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 9)).pack(side="left")
        self.background_status_label = tk.Label(
            footer, textvariable=self.background_status, bg=self.BG,
            fg=self.MUTED, font=("Segoe UI", 8),
        )
        self.background_status_label.pack(side="left", padx=(18, 0))
        tk.Label(footer, text="FOYDALANIŞ LOYIHA  •  FIM",
                 bg=self.BG, fg="#5d718d", font=("Segoe UI Semibold", 8)).pack(side="right")
        self._update_metrics()

    @staticmethod
    def _event_label(event_type: str) -> str:
        labels = {
            "CREATED": "Yangi fayl yaratildi",
            "MODIFIED": "Fayl özgartirildi",
            "DELETED": "Fayl öçirildi",
            "MOVED": "Fayl joyi özgartirildi",
            "DIRECTORY_DELETED": "Içki jild öçirildi",
            "DIRECTORY_MOVED": "Jild joyi özgartirildi",
            "RESTORED": "Fayl qayta tiklandi",
            "BACKUP_EXPORTED": "Himoyalangan zaxira arxivi saqlandi",
            "BACKUP_VERIFIED": "Himoyalangan zaxira arxivi tekşirildi",
            "BASELINE_CREATED": "Etalon yaratildi",
            "MONITOR_STARTED": "Oyna kuzatuvi boşlandi",
            "MONITOR_STOPPED": "Oyna kuzatuvi töxtatildi",
            "BACKGROUND_START_REQUESTED": "Fon kuzatuvini boşlaş söraldi",
            "BACKGROUND_STARTED": "Fon kuzatuvi boşlandi",
            "BACKGROUND_STOP_REQUESTED": "Fon kuzatuvini töxtatiş söraldi",
            "BACKGROUND_STOPPED": "Fon kuzatuvi töxtatildi",
            "AUTOSTART_ENABLED": "Avtomatik boşlaş yoqildi",
            "AUTOSTART_DISABLED": "Avtomatik boşlaş öçirildi",
            "ERROR": "Dastur xatoligi",
            "RETRY": "Qayta uriniş",
            "MOVED_PENDING": "Köçiriş tekşirilmoqda",
            "SECURITY_ERROR": "Xavfsizlik qoidasi buzildi",
            "BASELINE_TAMPERED": "Etalon ma'lumotlari buzilgan",
            "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
            "DATABASE_TAMPERED": "Ma'lumotlar bazasi özgartirilgan",
            "EVENT_GUARD_ERROR": "Jurnal himoyasi xatoligi",
            "UNKNOWN": "Noma'lum hodisa",
        }
        return labels.get(str(event_type or "UNKNOWN").upper(), "BOŞQA HODISA")

    @staticmethod
    def _risk_label(risk: str) -> str:
        return {"KRITIK": "JIDDIY", "O'RTA": "ÖRTA", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk)

    @staticmethod
    def _operator_context() -> str:
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USERNAME") or "noma'lum"
        try:
            host = socket.gethostname()
        except OSError:
            host = "noma'lum"
        user = str(user).replace("\n", " ").replace("\r", " ")[:128]
        host = str(host).replace("\n", " ").replace("\r", " ")[:128]
        return f"Foydalanuvçi={user}; kompyuter={host}; PID={os.getpid()}"

    def _record_ui_action(self, event_type: str, path: str, details: str) -> None:
        try:
            self.database.add_event(event_type, path, details=f"{details}; {self._operator_context()}")
            self._refresh_events()
            self._update_metrics()
        except Exception as exc:
            self.status.set(f"Amal bajarildi, ammo nazorat jurnaliga yozilmadi: {exc}")
            messagebox.showwarning(
                "Nazorat jurnaliga yozilmadi",
                f"Amal bajarildi, lekin uning qaydi saqlanmadi. Jurnal yaxlitligini tekşiring.\n\n{exc}",
                parent=self.root,
            )

    def _show_help(self) -> None:
        """Dastur içidagi batafsil, bölimlarga ajratilgan özbekça qöllanma."""
        window = tk.Toplevel(self.root)
        window.title("Foydalaniş qöllanmasi — FIM")
        window.geometry("1000x680")
        window.minsize(820, 560)
        window.configure(bg=self.BG)
        window.transient(self.root)
        window.update_idletasks()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - window.winfo_width()) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - window.winfo_height()) // 2)
        window.geometry(f"+{x}+{y}")
        window.lift()
        window.focus_set()

        hero = tk.Frame(window, bg="#123b38", padx=24, pady=19)
        hero.pack(fill="x", padx=18, pady=(18, 12))
        tk.Label(hero, text="FIM  /  FOYDALANIŞ QÖLLANMASI",
                 bg="#123b38", fg=self.ACCENT,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(hero, text="Fayllaringiz yaxlitligini nazorat qiling",
                 bg="#123b38", fg="#ffffff",
                 font=("Segoe UI Semibold", 20)).pack(anchor="w", pady=(6, 4))
        tk.Label(hero, text="Bosqiçma-bosqiç yöriqnoma, tugmalar izohi, xavfsizlik tavsiyalari va muammolar yeçimi.",
                 bg="#123b38", fg="#c3d9d5",
                 font=("Segoe UI", 9), wraplength=930, justify="left").pack(anchor="w")

        body = tk.Frame(window, bg=self.BG)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)

        pages = [
            ("Boşlaş", [
                ("Dastur nima qiladi?",
                 "FIM tanlangan jilddagi fayllarni tekşiradi, ularning SHA-256 xeşlarini etalon sifatida saqlaydi va keyingi özgarişlarni aniqlaydi. Fayl özgartirilsa, öçirilsa yoki joyi almaştirilsa, hodisa nazorat jurnaliga yoziladi. Dastur özgarişni özi bloklamaydi."),
                ("1-qadam — jild tanlaş",
                 "«Jildni tanlaş» tugmasini bosing va kuzatmoqçi bölgan jildni belgilang. Şaxsiy hujjatlar yoki loyiha jildi kabi kerakli manzilni tanlang. Windows tizimining himoyalangan jildlari uçun administrator ruxsati talab qilinişi mumkin."),
                ("2-qadam — etalon yaratiş",
                 "«Etalon yaratiş» tugmasini bosing. Dastur jild içidagi fayllarni tekşiradi, har birining SHA-256 xeşini hisoblaydi va mazmunini tiklaş uçun zaxira omboriga saqlaydi. Tekşiruv xatosiz tugamagunça avvalgi etalon özgarmaydi. Jarayon davomida fayllarni tahrirlamang."),
                ("3-qadam — kuzatuvni boşlaş",
                 "«Kuzatuvni boşlaş» tugmasini bosing. Dastur jilddagi yangi, özgargan, öçirilgan yoki köçirilgan fayllarni haqiqiy vaqtda kuzatadi. Bu usul dastur oynasi oçiq turganida işlaydi. Oyna yopilganda şu oynaga boğlangan kuzatuv töxtaydi."),
                ("Tavsiya etilgan tartib",
                 "Har bir yangi jild uçun: jildni tanlang → etalon yarating → etalon yaxlitligini tekşiring → kuzatuvni boşlang. Jildning mazmunini ataylab yangilaganingizdan keyingina yangi etalon yarating.")
            ]),
            ("Boşqaruv", [
                ("Jildni tanlaş",
                 "Kuzatiladigan jildni tanlaydi. Tanlangan manzil yuqoridagi yöl maydonida körinadi. Boşqa jildni tanlaş avvalgi etalonni avtomatik almaştirmaydi."),
                ("Etalon yaratiş",
                 "Tanlangan jilddagi fayllarning boşlanğiç holatini hisoblaydi va himoyalangan etalon bazasiga yozadi. Şu bilan birga fayllarning tiklaş nusxalari ham tayyorlanadi. Bu amalni faqat jildning ayni holati işonçli ekaniga amin bölganingizda bajaring."),
                ("Kuzatuvni boşlaş / töxtatiş",
                 "Birinçi tugma haqiqiy vaqtdagi kuzatuvni işga tuşiradi. Ikkinçisi faqat şu dastur oynasidagi kuzatuvni töxtatadi; alohida fon jarayonini töxtatmaydi."),
                ("Fon kuzatuvini boşlaş / töxtatiş",
                 "Fon jarayoni dastur oynasidan mustaqil işlaydi. Oynani yopsangiz ham davom etadi. Töxtatiş tugmasi unga xavfsiz töxtaş buyruğini yuboradi."),
                ("Windows bilan avtomatik boşlaş",
                 "Windows foydalanuvçisi tizimga kirganida fon jarayonini işga tuşiradigan vazifani rejalaştirgiçga qöşadi. Buning uçun avval etalon yaratilgan va aynan şu jild tanlangan bölişi kerak."),
                ("Avtomatik boşlaşni öçiriş",
                 "Avval yaratilgan avtomatik boşlaş vazifasini olib taşlaydi. Bu fon jarayonini darhol töxtatmaydi; zarur bölsa, fon kuzatuvini töxtatiş tugmasini ham bosing."),
                ("Fon qaydlarini oçiş",
                 "Fon jarayoni yozgan texnik qaydlar faylini oçadi. Xatolik yuz bersa, mutaxassisga uşbu qaydlar yordam berişi mumkin."),
                ("Jadval hisobotini saqlaş",
                 "Nazorat jurnalidagi hodisalarni jadval fayli körinişida saqlaydi. Faylni elektron jadval dasturida oçiş mumkin.")
            ]),
            ("Hodisalar", [
                ("Nazorat jadvali",
                 "Jadvalda hodisa vaqti, turi, xavf darajasi, fayl manzili va yangi SHA-256 xeşi körsatiladi. Qator ustiga ikki marta bosilsa, hodisaning batafsil ma'lumoti oçiladi."),
                ("Izlaş va saralaş",
                 "Izlaş maydoniga fayl nomi, manzil, hodisa turi yoki xeşning bir qismini kiriting. Xavf darajasi röyxati orqali faqat kerakli darajadagi hodisalarni köring. «Qayta yuklaş» jadvalni yangilaydi."),
                ("JIDDIY",
                 "Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid aniqlanganini bildiradi. Bunday holatda tiklaş va yangi kuzatuvni boşlaşdan oldin sababini aniqlang."),
                ("YUQORI",
                 "Kuzatilayotgan fayl özgartirilgan, öçirilgan yoki joyi almaştirilgan. Hodisani oçib, manzil va xeşlarni tekşiring. Özgariş sizga tegişli bölmasa, faylni işonçli zaxiradan tiklaşni körib çiqing."),
                ("ÖRTA",
                 "Qayta uriniş yoki vaqtinçalik muammo kabi e'tibor talab qiladigan, ammo darhol jiddiy xavf bölmagan hodisa."),
                ("PAST",
                 "Yangi fayl yaratilişi yoki foydalanuvçi tasdiği bilan muvaffaqiyatli tiklaş kabi odatiy hodisa."),
                ("Ogohlantirişlar",
                 "JIDDIY va YUQORI darajadagi hodisalar ekranda alohida ogohlantiriş sifatida çiqadi. Bir xil hodisa qayta-qayta takrorlansa, foydalanuvçini ortiqça bezovta qilmaslik uçun qisqa muddat içida takroriy ogohlantiriş çeklanadi.")
            ]),
            ("Tiklaş", [
                ("Tiklaşdan oldin",
                 "Tiklaş faqat etalon yaratilgan paytda zaxiraga olingan fayllar uçun işlaydi. Tanlangan jild etalon bilan mos bölişi, nazorat jurnali işonçli bölişi va zaxira nusxasining SHA-256 xeşi töğri çiqişi şart."),
                ("Tiklaş tartibi",
                 "1) Nazorat jadvalidan özgargan, öçirilgan yoki köçirilgan fayl hodisasini tanlang. 2) «Tanlangan faylni tiklaş» tugmasini bosing. 3) Körsatilgan manzilni tekşiring. 4) Tasdiqlaş oynasida «Ha» desangiz, zaxira nusxasi faylga qayta yoziladi. 5) Amal alohida «Fayl qayta tiklandi» hodisasi sifatida jurnalga qöşiladi."),
                ("Muhim ogohlantiriş",
                 "Tiklaş faylning hozirgi mazmunini almaştiradi. Agar hozirgi mazmun ham kerak bölsa, avval uni boşqa joyga nusxalang. Dastur faqat kuzatilayotgan jild içiga tiklaydi; taşqi manzilga tiklaşga ruxsat bermaydi."),
                ("Zaxira nusxalari qayerda?",
                 "Zaxiralar Windows foydalanuvçi profilidagi %LOCALAPPDATA%\\FIM\\backups jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozirça eski nusxalarni avtomatik tozalaş yöq; diskdagi böş joyni nazorat qiling. Bu alohida disk yoki masofaviy zaxira örnini bosmaydi.")
            ]),
            ("Fon", [
                ("Oyna içidagi kuzatuv va fon kuzatuvi farqi",
                 "Oyna içidagi kuzatuv dastur oynasi bilan birga işlaydi. Fon kuzatuvi esa alohida jarayonda işlaydi va oyna yopilgandan keyin ham davom etadi."),
                ("Fon jarayonini işga tuşiriş",
                 "Avval kerakli jildni tanlang va şu jild uçun etalon yarating. Söng «Fon kuzatuvini boşlaş» tugmasini bosing. Dastur etalon imzosini va jild mosligini tekşirmasdan fon jarayonini işga tuşirmaydi."),
                ("Windows kirişida avtomatik boşlaş",
                 "«Windows bilan avtomatik boşlaş» tugmasi foydalanuvçi tizimga kirganda işga tuşadigan vazifani yaratadi. Bu Windows xizmati emas; foydalanuvçi tizimga kirişi kerak. Vazifani öçiriş uçun «Avtomatik boşlaşni öçiriş» tugmasidan foydalaning."),
                ("Fon jarayonini töxtatiş",
                 "«Fon kuzatuvini töxtatiş» tugmasini bosing. Jarayonga xavfsiz töxtaş belgisi yuboriladi. Töxtaganiga işonç hosil qiliş uçun fon qaydlarini tekşirişingiz mumkin.")
            ]),
            ("Atamalar", [
                ("SHA-256 xeşi",
                 "Fayl mazmunidan hisoblanadigan raqamli iz. Fayl mazmuni özgarsa, xeş ham odatda özgaradi. Xeş faylning özini tiklamaydi; u özgarişni aniqlaş va nusxani tekşiriş uçun işlatiladi."),
                ("Etalon",
                 "Fayllarning işonçli deb qabul qilingan boşlanğiç holati. Keyingi holatlar şu ma'lumot bilan soliştiriladi."),
                ("HMAC-SHA256",
                 "Maxfiy kalit yordamida etalon va nazorat jurnalining özgartirilmaganini tekşiruvçi raqamli tasdiq. Windows DPAPI kalitni joriy foydalanuvçi profiliga boğlab himoyalaşga yordam beradi."),
                ("Nazorat jurnali",
                 "Dastur aniqlagan hodisalar ketma-ketligi. Yozuvlar HMAC zanjiri bilan boğlanadi. Jurnal yaxlitligi buzilgan bölsa, dastur işonçsiz ma'lumotga tayangan holda tiklaşni bloklaydi."),
                ("Zaxira nusxasi",
                 "Etalon yaratilgan vaqtdagi fayl mazmunining alohida saqlangan nusxasi. Tiklaşdan oldin uning xeşi qayta tekşiriladi."),
                ("Haqiqiy vaqtdagi kuzatuv",
                 "Fayl tizimida sodir bölayotgan hodisalarni kutmasdan aniqlaşga möljallangan kuzatuv usuli."),
                ("Himoya çegarasi",
                 "Dastur özgarişlarni aniqlaydi va qayd etadi, lekin zararli dasturni töxtatmaydi. Joriy zaxira ombori şu kompyuter va foydalanuvçi profilida joylaşadi. Mahalliy administrator yoki şu foydalanuvçi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.")
            ]),
            ("Yeçimlar", [
                ("Jildni tanlab bölmayapti",
                 "Jild mavjudligini va unga kiriş huquqingiz borligini tekşiring. Windows himoyalangan jildi bölsa, dasturni administrator sifatida işga tuşiriş talab qilinişi mumkin. Belgili havola yoki maxsus yönaltiruvçi jildlar xavfsizlik sababli qabul qilinmaydi."),
                ("Etalon yaratiş xato bilan tugadi",
                 "Xato oynasidagi manzil va sababni öqing. Fayl oçiq yoki band bölişi, ruxsat yetişmasligi yoki tekşiruv vaqtida özgarişi mumkin. Muammoni bartaraf etib, etalon yaratişni qayta bajaring. Çala natija eski etalonni almaştirmaydi."),
                ("Fon kuzatuvi boşlanmayapti",
                 "Etalon mavjudligi, uning yaxlitligi va tanlangan jild mosligini tekşiring. Fon jarayoni allaqaçon işlayotgan bölişi ham mumkin. Fon qaydlarini oçib, oxirgi xabarni köring."),
                ("Faylni tiklab bölmayapti",
                 "Etalon uçun zaxira nusxasi mavjudligini tekşiring. Jild yöli etalon yaratilgan manzil bilan bir xil bölişi kerak. Nazorat jurnali yaxlitligi buzilgan bölsa, tiklaş xavfsizlik sababli bloklanadi."),
                ("Jadvalda hodisa körinmayapti",
                 "Izlaş maydonini tozalang, xavf darajasini «Barça darajalar»ga qaytaring va «Qayta yuklaş»ni bosing."),
                ("Yordam kerak",
                 "Muammoni takrorlaş ketma-ketligini yozib oling va fon qaydlari faylini saqlang. Maxfiy fayllar mazmunini yoki şaxsiy ma'lumotlarni begonalarga yubormang.")
            ]),
            ("Tezkor", [
                ("F1 — qöllanmani oçiş",
                 "Istalgan vaqtda F1 tugmasini bosing yoki yuqori öng burçakdagi «?» tugmasini tanlang."),
                ("F2 — etalon yaratiş",
                 "Tanlangan jild uçun fayllar etalonini qayta yaratadi. Işonçli jild ekanini tekşirmasdan bosmang."),
                ("F5 — jadvalni yangilaş",
                 "Nazorat jurnalidagi sönggi hodisalarni qayta yuklaydi."),
                ("F6 / Shift + F6 — oyna kuzatuvi",
                 "F6 kuzatuvni boşlaydi, Shift + F6 esa oyna içidagi kuzatuvni töxtatadi."),
                ("F7 / Shift + F7 — fon kuzatuvi",
                 "F7 fon kuzatuvini boşlaydi, Shift + F7 esa unga xavfsiz töxtatiş buyruğini yuboradi."),
                ("F8 — yaxlitlikni tekşirish",
                 "Etalonning HMAC imzosini, nazorat jurnalining HMAC zanjirini va alohida himoya belgisini tekshiradi. Muammo topilsa, yozuvlar özgartirilmaydi."),
                ("F9 — zaxira arxivini tekşirish",
                 "Tanlangan .fimbackup arxivining HMAC imzosini, fayl xeshlarini, DPAPI kalitini va ichidagi ma'lumotlar bazasini tekshiradi. Arxiv ichidagi fayllarni tiklamaydi yoki özgartirmaydi."),
                ("Ctrl + F — izlaş",
                 "Hodisalarni izlaş maydoniga ötadi."),
                ("Ctrl + L — izlaş maydoni",
                 "Izlaş maydoniga fokusni ötkazadi."),
                ("Ctrl + A — barçasini tanlaş",
                 "Izlaş maydoni fokusda bölsa, undagi barça matnni tanlaydi."),
                ("Ctrl + E — hisobot",
                 "Jadval hisobotini saqlaş oynasini oçadi."),
                ("Ctrl + R — tiklaş",
                 "Tanlangan mos hodisa böyiça faylni tiklaş amalini boşlaydi; avval rozilik söraladi."),
                ("Ctrl + C — manzil nusxasi",
                 "Tanlangan hodisaning fayl manzilini vaqtinçalik buferga nusxalaydi."),
                ("Ctrl + Shift + C — xeş nusxasi",
                 "Tanlangan hodisaning SHA-256 xeşini vaqtinçalik buferga nusxalaydi."),
                ("Ctrl + Shift + S — etalon",
                 "Tanlangan jild uçun yangi etalon yaratişni boşlaydi; avvalgi etalon yangilanişi mumkin."),
                ("Ctrl + Shift + B — himoyalangan zaxira",
                 "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisini imzolangan arxivga saqlaydi. Arxivni boşqa Windows foydalanuvçisida oçib bölmaydi."),
                ("Siçqonçaning öng tugmasi",
                 "Hodisa ustida bosilganda nusxalaş, tafsilotlarni oçiş va tiklaş buyruqlarini körsatadi."),
                ("Esc — filtrlarni tozalaş",
                 "Izlaş matni va xavf darajasi filtrini boşlanğiç holatga qaytaradi."),
                ("Ikki marta bosiş",
                 "Tanlangan hodisaning batafsil ma'lumotlarini oçadi.")
            ])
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
            content.tag_configure("heading", font=("Segoe UI Semibold", 12), foreground=self.ACCENT, spacing1=12, spacing3=4)
            content.tag_configure("body", font=("Segoe UI", 10), foreground=self.TEXT, lmargin1=8, lmargin2=8, spacing3=8)
            for heading, paragraph in sections:
                content.insert("end", heading + "\n", "heading")
                content.insert("end", paragraph + "\n\n", "body")
            content.configure(state="disabled")

        footer = tk.Frame(window, bg=self.BG)
        footer.pack(fill="x", padx=18, pady=(0, 16))
        tk.Label(footer, text="Qöllanmani istalgan vaqtda F1 tugmasi orqali oçişingiz mumkin.",
                 bg=self.BG, fg=self.MUTED, font=("Segoe UI", 9)).pack(side="left")
        ttk.Button(footer, text="Yopiş", command=window.destroy).pack(side="right")

    def _metric(self, parent: tk.Widget, title: str, value: str, subtitle: str,
                accent: str, column: int) -> tk.Label:
        card = tk.Frame(parent, bg=self.PANEL, highlightbackground=self.BORDER,
                        highlightthickness=1)
        card.grid(row=0, column=column, sticky="nsew",
                  padx=(0 if column == 0 else 7, 7 if column < 3 else 0))
        stripe = tk.Frame(card, bg=accent, height=3)
        stripe.pack(fill="x")
        tk.Label(card, text=title, bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=15, pady=(12, 5))
        label = tk.Label(card, text=value, bg=self.PANEL, fg=self.TEXT,
                         font=("Segoe UI Semibold", 18))
        label.pack(anchor="w", padx=15)
        tk.Label(card, text=subtitle, bg=self.PANEL, fg="#657b98",
                 font=("Segoe UI", 8)).pack(anchor="w", padx=15, pady=(4, 12))
        return label

    def _choose_folder(self) -> None:
        selected = filedialog.askdirectory(title="Kuzatiladigan jildni tanlang")
        if not selected:
            return
        current = self.folder.get().strip()
        if current and os.path.normcase(os.path.abspath(current)) != os.path.normcase(os.path.abspath(selected)):
            if self.monitor is not None:
                if not messagebox.askyesno(
                    "Kuzatuvni almaştiriş",
                    "Jildni almaştirsangiz, hozirgi oyna içidagi kuzatuv töxtaydi. Davom etasizmi?",
                    parent=self.root,
                ):
                    return
                self.monitor.stop()
                self.monitor = None
                self.metric_state.config(text="Öçiq", fg=self.TEXT)
            try:
                background_active, _pid = background_worker_status()
            except Exception:
                background_active = False
            if background_active:
                messagebox.showinfo(
                    "Fon kuzatuvi haqida",
                    "Alohida fon jarayoni avvalgi jildni kuzatişda davom etadi. Yangi jild uçun uni töxtatib, qayta işga tuşiring.",
                    parent=self.root,
                )
        self.folder.set(selected)

    def _scan_baseline(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Jildga kiriş imkoni yöq", access_error or "Jildni öqib bölmadi.")
            return
        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali ishonçsiz", "Nazorat jurnali yaxlitligi tasdiqlanmadi. Avval jurnal muammosini hal qiling.")
            return
        try:
            existing_count = self.database.count_baseline()
            has_existing_root = self.database.verify_baseline_root(folder)
        except Exception as exc:
            self._show_error(f"Etalon holatini tekşirib bölmadi: {exc}")
            return
        if (existing_count or has_existing_root) and not messagebox.askyesno(
            "Etalonni yangilaşni tasdiqlang",
            f"Yangi etalon avvalgi ishonçli holatni almashtiradi.\n\nJild: {folder}\nMavjud etalon fayllari: {existing_count}\n\nJilddagi joriy fayllar ishonçli ekanini tekşirdingizmi?",
            parent=self.root,
        ):
            return
        self.status.set("Jild tekşirilmoqda…")
        def worker() -> None:
            try:
                hashes, errors = scan_directory_detailed(folder)
                if errors:
                    details = "\n".join(f"{item.path}: {item.error}" for item in errors[:20])
                    extra = f"\n... yana {len(errors) - 20} ta xato" if len(errors) > 20 else ""
                    raise RuntimeError(
                        f"Tekşiriş töliq bajarilmadi ({len(errors)} ta xato). "
                        "Avvalgi etalon saqlab qolindi; çala natija yozilmadi.\n\n"
                        + details + extra
                    )
                records = []
                for path, digest in hashes.items():
                    target = Path(path)
                    before = target.stat()
                    confirmed_digest = calculate_sha256(target)
                    after = target.stat()
                    before_state = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    after_state = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                    if before_state != after_state or confirmed_digest != digest:
                        raise RuntimeError(f"Fayl etalonga yozilişidan oldin özgardi: {path}. Qayta tekşiring.")
                    records.append({"path": path, "sha256": digest,
                                    "size": after.st_size, "mtime_ns": after.st_mtime_ns})
                # Baseline imzolanishidan oldin tekshirilgan mazmun zaxiraga olinadi.
                # Zaxiralash xatosi bo'lsa, eski baseline o'zgarmaydi.
                for record in records:
                    self.backup_store.store_file(record["path"], record["sha256"])
                self.database.replace_baseline(records, root=folder)
                audit_warning = None
                try:
                    self.database.add_event(
                        "BASELINE_CREATED", folder,
                        details=f"Etalon yaratildi; fayllar soni={len(records)}; {self._operator_context()}",
                    )
                except Exception as audit_error:
                    audit_warning = str(audit_error)
                self.root.after(0, lambda warning=audit_warning: self._scan_done(
                    len(records), len(errors), warning
                ))
            except Exception as exc:
                self.root.after(0, lambda error=str(exc): self._show_error(error))
        threading.Thread(target=worker, daemon=True).start()

    def _scan_done(self, count: int, errors: int, audit_warning: str | None = None) -> None:
        self.status.set(f"Tekşiriş tugadi: {count} ta fayl; xatolar yöq")
        self._update_metrics()
        self._refresh_events()
        if audit_warning:
            messagebox.showwarning(
                "Etalon yaratildi, ammo jurnal qaydi saqlanmadi",
                f"Etalon yaratildi, lekin nazorat jurnaliga yozilmadi.\n\n{audit_warning}",
                parent=self.root,
            )
        else:
            messagebox.showinfo(
                "Tekşiruv yakunlandi",
                f"{count} ta fayl etalon va tekşirilgan zaxira nusxalariga saqlandi. Xatolar: 0.",
                parent=self.root,
            )

    def _start_monitor(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Jildga kiriş imkoni yöq", access_error or "Jildni öqib bölmadi.")
            return
        try:
            if self.monitor:
                self.monitor.stop()
            self.monitor = FileMonitor(folder, self.database,
                                       callback=lambda event: self.root.after(0, self._on_event, event))
            self.monitor.start()
            self._record_ui_action("MONITOR_STARTED", folder, "Oyna içidagi fayl kuzatuvi foydalanuvçi tomonidan boşlandi")
            self._local_monitor_failure_reported = False
            self.metric_state.config(text="Faol", fg=self.ACCENT)
            self.status.set("Haqiqiy vaqtdagi kuzatuv faol. Bu rejim dastur oynasi oçiq turganida işlaydi.")
        except Exception as exc:
            if self.monitor is not None:
                try:
                    self.monitor.stop()
                except Exception:
                    pass
                self.monitor = None
            self.metric_state.config(text="XATO", fg=self.RED)
            self._show_error(str(exc))

    def _stop_monitor(self) -> None:
        if self.monitor:
            self.monitor.stop()
            self.monitor = None
            self._record_ui_action("MONITOR_STOPPED", self.folder.get().strip() or "FIM", "Oyna içidagi fayl kuzatuvi foydalanuvçi tomonidan töxtatildi")
        self.metric_state.config(text="Öçiq", fg=self.TEXT)
        self.status.set("Kuzatuv töxtatildi")

    def _on_event(self, event: dict[str, str | None]) -> None:
        self._refresh_events()
        self._update_metrics()
        event_type = str(event.get("event_type") or "UNKNOWN")
        if event_type == "JOURNAL_INTEGRITY_ERROR" or (
            event_type == "SECURITY_ERROR" and self.monitor is not None and self.monitor._closed
        ):
            self._local_monitor_failure_reported = True
            self.metric_state.config(text="XATO", fg=self.RED)
        path = str(event.get("path") or "")
        self.status.set(f"Yangi hodisa aniqlandi: {self._event_label(event_type)} — {path}")
        alert = self.alert_manager.evaluate(event)
        if alert is not None:
            self._show_alert(alert.title, alert.message, alert.severity)

    def _show_alert(self, title: str, message: str, severity: str) -> None:
        """Takrorlanmaydigan, modal bölmagan xavfsizlik ogohlantirişi."""
        if not self.root.winfo_exists():
            return
        if self._active_alert is not None:
            try:
                if self._active_alert.winfo_exists():
                    self._active_alert.destroy()
            except tk.TclError:
                pass
        palette = {
            "KRITIK": ("#3b1e2b", "#ff7188"),
            "YUQORI": ("#39271e", "#ffad78"),
        }
        background, accent = palette.get(severity, ("#1d2d43", self.ACCENT))
        popup = tk.Toplevel(self.root)
        self._active_alert = popup
        popup.title("Xavfsizlik ogohlantirişi")
        popup.configure(bg=background)
        popup.resizable(False, False)
        popup.transient(self.root)
        popup.attributes("-topmost", True)
        frame = tk.Frame(popup, bg=background, padx=20, pady=16)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=f"{self._risk_label(severity)} XAVF", bg=background, fg=accent,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(frame, text=title, bg=background, fg=self.TEXT,
                 font=("Segoe UI Semibold", 12)).pack(anchor="w", pady=(5, 7))
        tk.Label(frame, text=message, bg=background, fg=self.MUTED,
                 font=("Segoe UI", 9), justify="left", wraplength=420).pack(anchor="w")
        ttk.Button(frame, text="Yopiş", command=popup.destroy).pack(anchor="e", pady=(12, 0))
        popup.update_idletasks()
        width, height = popup.winfo_width(), popup.winfo_height()
        x = self.root.winfo_rootx() + max(20, self.root.winfo_width() - width - 28)
        y = self.root.winfo_rooty() + 70
        popup.geometry(f"+{x}+{y}")
        popup.after(8000, lambda: popup.destroy() if popup.winfo_exists() else None)

    def _refresh_events(self) -> None:
        for item in self.table.get_children():
            self.table.delete(item)
        try:
            events = self.database.get_events(150)
        except Exception as exc:
            self.table.insert("", "end", values=(0, "—", "JURNAL XATOSI", "JIDDIY", "Jurnalni öqib bölmadi: " + str(exc), "—"), tags=("critical",))
            return
        self._event_rows = {}
        query = self.event_search.get().strip().lower() if hasattr(self, "event_search") else ""
        if query == "hodisani izlaş...":
            query = ""
        selected_risk_label = self.risk_filter.get() if hasattr(self, "risk_filter") else "Barça darajalar"
        selected_risk = {
            "JIDDIY": "KRITIK", "YUQORI": "YUQORI", "ÖRTA": "O'RTA",
            "PAST": "PAST", "ANIQLANMAGAN": "NOMA'LUM",
        }.get(selected_risk_label, selected_risk_label)
        visible_count = 0
        for event in events:
            digest = event.get("new_sha256") or "—"
            event_type = event.get("event_type", "")
            risk = classify_event_risk(event_type)
            if selected_risk != "Barça darajalar" and risk != selected_risk:
                continue
            if event.get("integrity_status") == "Eski yozuv — imzosiz":
                event_type += " [ESKI YOZUV, IMZOSIZ]"
            event_type_label = self._event_label(event_type.split(" [", 1)[0])
            if " [ESKI YOZUV, IMZOSIZ]" in event_type:
                event_type_label += " [ESKI YOZUV, IMZOSIZ]"
            risk_label = self._risk_label(risk)
            path = event.get("path", "")
            created_at = event.get("created_at", "")
            searchable = " ".join((str(created_at), str(event_type), str(event_type_label),
                                   str(risk), str(risk_label), str(path), str(digest),
                                   str(event.get("old_sha256") or ""),
                                   str(event.get("details") or ""))).lower()
            if query and query not in searchable:
                continue
            risk_tag = {
                "KRITIK": "critical", "YUQORI": "high",
                "ÖRTA": "medium", "PAST": "low",
            }.get(risk, "unknown")
            event_id = int(event.get("id") or 0)
            self._event_rows[event_id] = event
            self.table.insert("", "end", values=(
                event_id, created_at, event_type_label, risk_label, path, digest
            ), tags=(risk_tag,))
            visible_count += 1
        if visible_count == 0:
            self.table.insert("", "end", values=(
                0, "—", "HODISA TOPILMADI", "—",
                "Izlaş yoki xavf darajasi böyiça natija topilmadi", "—"
            ), tags=("unknown",))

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
        if event.widget is self.table:
            self._copy_selected_path()
            return "break"
        return None

    def _copy_hash_shortcut(self, event):
        if event.widget is self.table:
            self._copy_selected_hash()
            return "break"
        return None

    def _copy_selected_hash(self) -> None:
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa oliş uçun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        value = str(values[5] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("SHA-256 xeşi buferga nusxalandi")

    def _show_event_context_menu(self, event) -> None:
        row = self.table.identify_row(event.y)
        if not row:
            return
        self.table.selection_set(row)
        menu = tk.Menu(self.root, tearoff=False, bg=self.PANEL_ALT, fg=self.TEXT,
                       activebackground="#24476a", activeforeground="#ffffff")
        menu.add_command(label="Fayl manzilidan nusxa oliş", command=self._copy_selected_path)
        menu.add_command(label="SHA-256 xeşidan nusxa oliş", command=self._copy_selected_hash)
        menu.add_separator()
        menu.add_command(label="Hodisa tafsilotlarini oçiş", command=self._show_selected_event)
        menu.add_command(label="Tanlangan faylni tiklaş", command=self._restore_selected_event)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _copy_selected_path(self) -> None:
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa oliş uçun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        value = str(values[4] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("Fayl manzili buferga nusxalandi")

    def _clear_event_filters(self) -> None:
        self.event_search.set("")
        self.risk_filter.set("Barça darajalar")
        self._refresh_events()

    def _show_selected_event(self, _event=None) -> None:
        selection = self.table.selection()
        if not selection:
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        labels = ("Hodisa raqami", "Vaqt", "Hodisa turi", "Xavf darajasi", "Fayl manzili", "Yangi SHA-256 xeşi")
        details = "\n\n".join(
            f"{label}:\n{value}" for label, value in zip(labels, values)
        )
        try:
            event = self._event_rows.get(int(values[0]), {})
        except (TypeError, ValueError):
            event = {}
        extra = (
            ("Oldingi SHA-256 xeşi", event.get("old_sha256") or "—"),
            ("Jurnal yaxlitligi", event.get("integrity_status") or "Aniqlanmagan"),
            ("Izoh", event.get("details") or "Qöşimça izoh yöq"),
        )
        details += "\n\n" + "\n\n".join(
            f"{label}:\n{value}" for label, value in extra
        )
        messagebox.showinfo("Hodisa tafsilotlari", details, parent=self.root)

    def _restore_selected_event(self) -> None:
        selection = self.table.selection()
        if not selection:
            messagebox.showinfo("Hodisa tanlanmagan", "Tiklaş uçun nazorat jadvalidan hodisani tanlang.")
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
            messagebox.showwarning("Hodisa topilmadi", "Jadvalni qayta yuklang va hodisani yana tanlang.")
            return
        event_type = str(event.get("event_type") or "")
        if event_type not in {"MODIFIED", "DELETED", "MOVED"}:
            messagebox.showwarning(
                "Tiklaş mumkin emas",
                "Faqat özgartirilgan, öçirilgan yoki köçirilgan faylni tiklaş mumkin."
            )
            return
        path = str(event.get("path") or "")
        try:
            baseline = self.database.get_baseline(path)
        except Exception as exc:
            self._show_error(f"Etalon ma'lumotini öqib bölmadi: {exc}")
            return
        old_digest = str((baseline or {}).get("sha256") or "")
        folder = self.folder.get().strip()
        if not path or not old_digest or not folder:
            messagebox.showwarning("Etalon ma'lumoti yetarli emas", "Oldingi xeş yoki kuzatiladigan jild aniqlanmadi.")
            return
        if not self.database.verify_baseline_root(folder):
            messagebox.showwarning("Jild mos emas", "Tanlangan jild uşbu etalon bilan mos emas.")
            return
        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali işonçsiz", "Tiklaş taqiqlandi: avval nazorat jurnalining HMAC yaxlitligini tekşiriş zarur.")
            return
        if not self.backup_store.has_snapshot(old_digest):
            messagebox.showerror("Zaxira nusxasi topilmadi", "Uşbu etalon uçun tekşirilgan zaxira nusxasi mavjud emas.")
            return
        confirmed = messagebox.askyesno(
            "Faylni tiklaşga rozilik bering",
            f"Quyidagi fayl etalonda saqlangan avvalgi holatiga qaytariladi:\n\n{path}\n\n"
            "Faylning hozirgi mazmuni zaxira nusxasi bilan almaştiriladi. Davom etişga rozimisiz?",
            parent=self.root,
        )
        if not confirmed:
            return
        try:
            restored = self.backup_store.restore_file(path, old_digest, folder)
            try:
                self.database.add_event(
                    "RESTORED", path,
                    old_sha256=str(event.get("new_sha256") or "") or None,
                    new_sha256=old_digest,
                    details=f"Foydalanuvçi roziligi bilan etalon nusxasi tiklandi; dastlabki hodisa raqami={event_id}; {self._operator_context()}",
                )
            except Exception as audit_error:
                messagebox.showwarning(
                    "Fayl tiklandi, ammo nazorat jurnaliga yozişda xato yuz berdi",
                    f"Fayl tiklandi: {restored}\nNazorat jurnaliga yozişda xato: {audit_error}",
                    parent=self.root,
                )
                self._refresh_events()
                return
            self._refresh_events()
            self._update_metrics()
            messagebox.showinfo("Tiklaş yakunlandi", f"Fayl etalondagi holatiga qaytarildi:\n{restored}", parent=self.root)
        except Exception as exc:
            self._show_error(f"Faylni tiklab bölmadi: {exc}")

    def _poll_background_status(self) -> None:
        """Fon jarayoni soğliğini muntazam tekşiradi va kutilmagan töxtaşni qayd etadi."""
        if self.monitor is not None:
            observer = self.monitor._observer
            if self.monitor._closed or observer is None or not observer.is_alive():
                self.monitor.stop()
                self.monitor = None
                self.metric_state.config(text="TÖXTAGAN", fg=self.RED)
                if not self._local_monitor_failure_reported:
                    self._local_monitor_failure_reported = True
                    details = "Oyna içidagi fayl kuzatuvi kutilmaganda töxtadi. Etalon va nazorat jurnali yaxlitligini tekşiring."
                    try:
                        self.database.add_event("ERROR", self.folder.get().strip() or "FIM", details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    messagebox.showwarning("Fayl kuzatuvi töxtadi", details, parent=self.root)
        try:
            active, pid = background_worker_status()
            if active:
                suffix = f" · PID {pid}" if pid else ""
                self.background_status.set(f"Fon kuzatuvi: FAOL{suffix}")
                self.background_status_label.config(fg=self.ACCENT)
                self._background_was_active = True
                self._background_start_requested_at = None
                self._background_stop_requested = False
                self._background_failure_reported = False
            else:
                self.background_status.set("Fon kuzatuvi: ÖÇIQ")
                self.background_status_label.config(fg=self.MUTED)
                if self._background_was_active:
                    self._background_was_active = False
                    if not self._background_stop_requested and not self._background_failure_reported:
                        self._background_failure_reported = True
                        details = "Fon kuzatuvi kutilmaganda töxtadi. Fon qaydlarini tekşiring va etalon yaxlitligini tasdiqlang."
                        try:
                            self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                            self._refresh_events()
                            self._update_metrics()
                        except Exception:
                            pass
                        messagebox.showwarning("Fon kuzatuvi töxtadi", details, parent=self.root)
                if (
                    self._background_start_requested_at is not None
                    and not self._background_stop_requested
                    and not self._background_failure_reported
                    and time.monotonic() - self._background_start_requested_at >= 10.0
                ):
                    self._background_start_requested_at = None
                    self._background_failure_reported = True
                    details = "Fon kuzatuvi 10 soniya içida işga tuşmadi. Fon qaydlarini tekşiring."
                    try:
                        self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    messagebox.showwarning("Fon kuzatuvi işga tuşmadi", details, parent=self.root)
                self._background_stop_requested = False
        except Exception as exc:
            self.background_status.set("Fon kuzatuvi: HOLAT ANIQLANMADI")
            self.background_status_label.config(fg="#e8bd62")
            self.status.set(f"Fon holatini tekşirişda xato: {exc}")
        try:
            if self.root.winfo_exists():
                self.root.after(3000, self._poll_background_status)
        except tk.TclError:
            return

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
        self.metric_integrity.config(text="Işonçli" if valid else "XATO",
                                     fg=self.ACCENT if valid else self.RED)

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
            text="Işonçli" if baseline_valid and journal_valid else "XATO",
            fg=self.ACCENT if baseline_valid and journal_valid else self.RED,
        )
        if baseline_valid and journal_valid:
            self.status.set("Etalon va nazorat jurnali yaxlitligi tasdiqlandi")
            messagebox.showinfo(
                "Yaxlitlik tasdiqlandi",
                "Etalon HMAC imzosi, nazorat jurnalining HMAC zanjiri va alohida himoya belgisi töğri.",
                parent=self.root,
            )
        else:
            self.status.set("Yaxlitlik tekşiruvida xato aniqlandi")
            messagebox.showerror(
                "Yaxlitlik tasdiqlanmadi",
                "Etalon yoki nazorat jurnalining himoyasi tekşiruvdan ötmadi. Yangi etalon yaratish yoki kuzatuvni davom ettirishdan oldin muammoni tekşiring.",
                parent=self.root,
            )

    def _verify_secure_backup(self) -> None:
        source = filedialog.askopenfilename(
            title="Tekşiriladigan himoyalangan zaxira arxivini tanlang",
            filetypes=[("FIM himoyalangan zaxirasi", "*.fimbackup")],
        )
        if not source:
            return
        try:
            payload = self.database.verify_secure_backup_bundle(source)
            self._record_ui_action(
                "BACKUP_VERIFIED", source,
                "Himoyalangan zaxira arxivining imzosi, xeshlari, DPAPI kaliti va ma'lumotlar bazasi tekshirildi",
            )
            created_at = str(payload.get("created_at") or "Noma'lum")
            original_path = str(payload.get("original_database_path") or "Manzil körsatilmagan")
            file_count = len(payload.get("files", {}))
            messagebox.showinfo(
                "Zaxira arxivi ishonçli",
                f"Arxivning barcha tekşiruvlari muvaffaqiyatli ötdi.\n\n"
                f"Yaratilgan vaqt: {created_at}\n"
                f"Arxiv fayllari: {file_count} ta\n"
                f"Asl ma'lumotlar bazasi: {original_path}",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Zaxira arxivi ishonçli emas yoki tekşirib bölmadi: {exc}")

    def _export_secure_backup(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Himoyalangan zaxira nusxasini saqlaş",
            defaultextension=".fimbackup",
            filetypes=[("FIM himoyalangan zaxirasi", "*.fimbackup")],
            initialfile="FIM-himoyalangan-zaxira.fimbackup",
        )
        if not destination:
            return
        try:
            archive = self.database.export_secure_backup(destination)
            self._record_ui_action(
                "BACKUP_EXPORTED", str(archive),
                "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisi alohida arxivga saqlandi",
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
            title="Hisobotni saqlaş", defaultextension=".csv",
            filetypes=[("Jadval fayli (CSV)", "*.csv")], initialfile="xavfsizlik_hisoboti.csv")
        if destination:
            try:
                ReportExporter(self.database).export_csv(destination)
                messagebox.showinfo("Hisobot tayyor", f"Hisobot saqlandi:\n{destination}")
            except Exception as exc:
                self._show_error(str(exc))

    def _show_error(self, error: str) -> None:
        self.status.set("Xatolik yuz berdi")
        messagebox.showerror("Dastur xatoligi", error)

    def _start_background(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Jildga kiriş imkoni yöq", access_error or "Jildni öqib bölmadi.")
            return
        ok, message = start_background_worker(folder)
        if ok:
            self._background_stop_requested = False
            self._background_failure_reported = False
            self._background_start_requested_at = time.monotonic()
            self._record_ui_action("BACKGROUND_START_REQUESTED", folder, "Alohida fon kuzatuvini işga tuşiriş buyruği yuborildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon kuzatuvi", message)

    def _stop_background(self) -> None:
        ok, message = stop_background_worker()
        if ok:
            self._background_stop_requested = True
            self._background_start_requested_at = None
            self._record_ui_action("BACKGROUND_STOP_REQUESTED", self.folder.get().strip() or "FIM", "Fon kuzatuviga töxtaş buyruği yuborildi")
        self.status.set(message)
        messagebox.showinfo("Fon kuzatuvi", message)

    def _install_autostart(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        if not self.database.verify_baseline_integrity() or not self.database.verify_baseline_root(folder):
            messagebox.showwarning("Etalon mos emas", "Avval aynan şu jild uçun töliq etalon yarating.")
            return
        ok, message = install_logon_task(folder)
        if ok:
            self._record_ui_action("AUTOSTART_ENABLED", folder, "Windows tizimiga kirişda avtomatik boşlaş vazifasi yaratildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boşlaş", message)

    def _remove_autostart(self) -> None:
        ok, message = remove_logon_task()
        if ok:
            self._record_ui_action("AUTOSTART_DISABLED", self.folder.get().strip() or "FIM", "Avtomatik boşlaş vazifasi olib taşlandi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boşlaş", message)

    def _open_worker_log(self) -> None:
        if not WORKER_LOG.is_file():
            messagebox.showinfo("Fon qaydlari", "Hozirça fon kuzatuvi qaydlar fayli yaratilmagan.")
            return
        try:
            os.startfile(str(WORKER_LOG))
        except OSError as exc:
            self._show_error(f"Fon qaydlarini oçib bölmadi: {exc}")

    def _on_close(self) -> None:
        self._stop_monitor()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()

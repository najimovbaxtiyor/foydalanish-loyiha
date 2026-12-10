"""7-ekran (Hisobotlar), 8-ekran (Sozlamalar) va 9-ekran (Dastur haqida) sahifalari."""
from __future__ import annotations

import getpass
import os
import platform
import socket
import tkinter as tk
from tkinter import ttk

from fim_app.config.settings import APP_NAME, APP_VERSION, legacy_data_home
from fim_app.ui.theme import (
    Palette,
    create_card_panel,
    create_metric_card,
    create_page_header,
    create_scrollable_page,
)


def build_reports_page(app, parent: tk.Frame) -> None:
    content = create_scrollable_page(parent)
    create_page_header(
        content,
        "07 / TAHLIL VA EKSPORT",
        "Hisobotlar",
        "SQLite nazorat jurnali va etalon bazasidan real vaqtda hisoblangan xavf statistikasi hamda CSV hisobot eksporti.",
        badge_text="REPORTEXPORTER · UTF-8 CSV",
    )

    cards = tk.Frame(content, bg=Palette.BG)
    cards.pack(fill="x", pady=(0, 12))
    for col in range(4):
        cards.grid_columnconfigure(col, weight=1, uniform="rep_metric")
    app.rep_card_baseline = create_metric_card(cards, "ETALON FAYLLARI", "0", "Kuzatuv ostidagi obyektlar", Palette.ACCENT, 0)
    app.rep_card_total = create_metric_card(cards, "JAMI HODISALAR", "0", "HMAC bilan tekshirilgan", Palette.BLUE, 1)
    app.rep_card_critical = create_metric_card(cards, "JIDDIY VA YUQORI", "0", "Tezkor tahlil talab qiladi", Palette.RED, 2)
    app.rep_card_other = create_metric_card(cards, "O‘RTA VA PAST", "0", "Odatiy va retry hodisalar", Palette.YELLOW, 3)

    ctrl_outer, ctrl = create_card_panel(content, padding_x=14, padding_y=12)
    ctrl_outer.pack(fill="x", pady=(0, 12))
    row = tk.Frame(ctrl, bg=Palette.PANEL)
    row.pack(fill="x")
    ttk.Button(
        row, text="CSV hisobotini eksport qilish (Ctrl+E)", style="Accent.TButton",
        command=app._export,
    ).pack(side="left", padx=(0, 8))
    ttk.Button(row, text="Statistikani yangilash (F5)", command=app._refresh_reports_page).pack(side="left")
    note = tk.Label(
        ctrl, text="Eksport: UTF-8 BOM CSV · o‘zbekcha ustunlar · formula injection himoyasi",
        bg=Palette.PANEL, fg=Palette.MUTED, font=("Segoe UI", 8), anchor="w", justify="left",
    )
    note.pack(fill="x", pady=(6, 0))

    body = tk.Frame(content, bg=Palette.BG)
    body.pack(fill="both", expand=True)
    body.grid_columnconfigure(0, weight=3)
    body.grid_columnconfigure(1, weight=2)
    body.grid_rowconfigure(0, weight=1)

    tbl_outer, tbl_inner = create_card_panel(body, padding_x=14, padding_y=12)
    tbl_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    tk.Label(
        tbl_inner, text="HODISA TURLARI KESIMIDAGI HAQIQIY STATISTIKA", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(anchor="w", pady=(0, 8))
    wrap = tk.Frame(tbl_inner, bg=Palette.PANEL)
    wrap.pack(fill="both", expand=True)
    cols = ("event_type", "risk", "count", "latest")
    app.reports_table = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse", height=8)
    for col, title, width in (
        ("event_type", "HODISA TURI", 210),
        ("risk", "XAVF DARAJASI", 105),
        ("count", "SONI", 75),
        ("latest", "OXIRGI QAYD", 145),
    ):
        app.reports_table.heading(col, text=title)
        app.reports_table.column(col, width=width, minwidth=65, anchor="w", stretch=(col == "event_type"))
    y_scr = ttk.Scrollbar(wrap, orient="vertical", command=app.reports_table.yview)
    x_scr = ttk.Scrollbar(wrap, orient="horizontal", command=app.reports_table.xview)
    app.reports_table.configure(yscrollcommand=y_scr.set, xscrollcommand=x_scr.set)
    app.reports_table.grid(row=0, column=0, sticky="nsew")
    y_scr.grid(row=0, column=1, sticky="ns")
    x_scr.grid(row=1, column=0, sticky="ew")
    wrap.grid_rowconfigure(0, weight=1)
    wrap.grid_columnconfigure(0, weight=1)

    bars_outer, bars_inner = create_card_panel(body, padding_x=14, padding_y=12)
    bars_outer.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    tk.Label(
        bars_inner, text="XAVF DARAJASI BO‘YICHA TAQSIMOT", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(anchor="w", pady=(0, 10))
    app.report_bars_container = tk.Frame(bars_inner, bg=Palette.PANEL)
    app.report_bars_container.pack(fill="both", expand=True)


def build_settings_page(app, parent: tk.Frame) -> None:
    content = create_scrollable_page(parent)
    create_page_header(
        content,
        "08 / TIZIM SOZLAMALARI",
        "Sozlamalar",
        "Monitoring parametrlari, ogohlantirish chegaralari, Windows avtomatik boshlash vazifasi va haqiqiy saqlash manzillari.",
        badge_text="%LOCALAPPDATA%\\Integrex",
    )

    body = tk.Frame(content, bg=Palette.BG)
    body.pack(fill="both", expand=True)
    body.grid_columnconfigure(0, weight=1)
    body.grid_columnconfigure(1, weight=1)
    body.grid_rowconfigure(0, weight=1)

    left_outer, left = create_card_panel(body, padding_x=14, padding_y=12)
    left_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    tk.Label(
        left, text="KUZATUV VA INTERFEYS SOZLAMALARI", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(anchor="w", pady=(0, 10))

    app.pref_debounce = tk.StringVar(value=str(app.preferences.debounce_seconds))
    app.pref_cooldown = tk.StringVar(value=str(app.preferences.alert_cooldown_seconds))
    app.pref_event_limit = tk.StringVar(value=str(app.preferences.event_display_limit))
    app.pref_chunk_kb = tk.StringVar(value=str(app.preferences.scan_chunk_size_kb))
    app.pref_popup_enabled = tk.BooleanVar(value=app.preferences.popup_alerts_enabled)

    fields = [
        ("Hodisa barqarorlashuv kechikishi (soniya, 0.1–10.0):", app.pref_debounce, ("0.2", "0.5", "1.0", "2.0", "5.0")),
        ("Takroriy ogohlantirish oralig‘i (soniya, 0–3600):", app.pref_cooldown, ("10", "30", "60", "120", "300")),
        ("Jurnalda ko‘rsatiladigan yozuvlar soni:", app.pref_event_limit, ("100", "150", "300", "500", "1000")),
        ("SHA-256 skanerlash bo‘lagi hajmi (KiB):", app.pref_chunk_kb, ("256", "512", "1024", "2048", "4096")),
    ]
    for label_text, var, choices in fields:
        row = tk.Frame(left, bg=Palette.PANEL)
        row.pack(fill="x", pady=5)
        tk.Label(row, text=label_text, bg=Palette.PANEL, fg=Palette.MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 3))
        combo = ttk.Combobox(row, textvariable=var, values=choices)
        combo.pack(fill="x")

    popup_chk = ttk.Checkbutton(
        left,
        text="JIDDIY va YUQORI hodisalar uchun qalqib chiquvchi ogohlantirishlarni ko‘rsatish",
        variable=app.pref_popup_enabled,
    )
    popup_chk.pack(anchor="w", pady=(8, 12))

    btn_row = tk.Frame(left, bg=Palette.PANEL)
    btn_row.pack(fill="x", pady=(2, 0))
    ttk.Button(btn_row, text="Sozlamalarni saqlash", style="Accent.TButton", command=app._save_preferences_action).pack(side="left", padx=(0, 8))
    ttk.Button(btn_row, text="Standart holatga qaytarish", command=app._reset_preferences_action).pack(side="left")

    right_outer, right = create_card_panel(body, padding_x=14, padding_y=12)
    right_outer.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    tk.Label(
        right, text="WINDOWS AVTOMATIK BOSHLASH VA SAQLASH MANZILLARI", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(anchor="w", pady=(0, 10))

    auto_box = tk.Frame(right, bg=Palette.CARD, highlightbackground=Palette.BORDER, highlightthickness=1)
    auto_box.pack(fill="x", pady=(0, 10))
    auto_desc = tk.Label(
        auto_box,
        text="Windows Task Scheduler («FIM Fon Kuzatuvi») — foydalanuvchi tizimga kirganida fon kuzatuvini ishga tushiradi:",
        bg=Palette.CARD, fg=Palette.MUTED, font=("Segoe UI", 9), wraplength=360, justify="left",
    )
    auto_desc.pack(anchor="w", fill="x", padx=12, pady=(8, 6))
    auto_box.bind(
        "<Configure>",
        lambda e, lbl=auto_desc: lbl.configure(wraplength=max(220, e.width - 24)),
    )
    auto_btns = tk.Frame(auto_box, bg=Palette.CARD)
    auto_btns.pack(fill="x", padx=12, pady=(0, 8))
    ttk.Button(auto_btns, text="Avtomatik boshlash +", command=app._install_autostart).pack(side="left", padx=(0, 8))
    ttk.Button(auto_btns, text="O‘chirish", command=app._remove_autostart).pack(side="left")

    paths_frame = tk.Frame(right, bg=Palette.PANEL)
    paths_frame.pack(fill="both", expand=True)
    app.settings_path_labels = {}
    for key, title in (
        ("app_data", "Asosiy ma’lumotlar jildi"),
        ("database", "SQLite ma’lumotlar bazasi"),
        ("key_path", "DPAPI / HMAC kalit fayli"),
        ("backups", "Zaxira ombori"),
        ("prefs", "Sozlamalar fayli"),
        ("worker_log", "Fon kuzatuvi jurnali"),
    ):
        card = tk.Frame(paths_frame, bg=Palette.CARD, highlightbackground=Palette.BORDER, highlightthickness=1)
        card.pack(fill="x", pady=3)
        tk.Label(card, text=title, bg=Palette.CARD, fg=Palette.MUTED, font=("Segoe UI Semibold", 8)).pack(
            anchor="w", padx=10, pady=(5, 1)
        )
        lbl = tk.Label(card, text="—", bg=Palette.CARD, fg=Palette.TEXT, font=("Consolas", 8), wraplength=360, justify="left")
        lbl.pack(anchor="w", fill="x", padx=10, pady=(0, 5))
        card.bind(
            "<Configure>",
            lambda e, target_lbl=lbl: target_lbl.configure(wraplength=max(220, e.width - 20)),
        )
        app.settings_path_labels[key] = lbl


def build_about_page(app, parent: tk.Frame) -> None:
    content = create_scrollable_page(parent)
    create_page_header(
        content,
        "09 / MAHSULOT VA TIZIM MA’LUMOTI",
        "Dastur haqida",
        "Integrex (FIM) versiyasi, joriy kompyuter muhiti, qo‘llanilayotgan himoya mexanizmlari va foydalanish qo‘llanmasi.",
        badge_text=f"v{APP_VERSION}",
    )

    top = tk.Frame(content, bg=Palette.BG)
    top.pack(fill="x", pady=(0, 12))
    top.grid_columnconfigure(0, weight=1)
    top.grid_columnconfigure(1, weight=1)

    info_outer, info = create_card_panel(top, padding_x=14, padding_y=12)
    info_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    tk.Label(info, text="INTEGRIX (FIM)", bg=Palette.PANEL, fg=Palette.ACCENT, font=("Segoe UI Semibold", 15)).pack(anchor="w")
    tk.Label(info, text=APP_NAME, bg=Palette.PANEL, fg=Palette.TEXT, font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 8))
    for k, v in (
        ("Versiya", APP_VERSION),
        ("Platforma", "Windows 10 / 11 (Tkinter/ttk)"),
        ("Xeshlash algoritmi", "SHA-256 (1 MiB oqimli)"),
        ("Imzo va yaxlitlik", "HMAC-SHA256 + Event Guard"),
        ("Kalit himoyasi", "Windows DPAPI + ACL (icacls)"),
        ("Ma’lumotlar bazasi", "SQLite (WAL rejimi)"),
    ):
        row = tk.Frame(info, bg=Palette.CARD, highlightbackground=Palette.BORDER, highlightthickness=1)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=k, bg=Palette.CARD, fg=Palette.MUTED, font=("Segoe UI", 9)).pack(side="left", padx=10, pady=5)
        tk.Label(row, text=v, bg=Palette.CARD, fg=Palette.TEXT, font=("Segoe UI Semibold", 9)).pack(side="right", padx=10, pady=5)

    sys_outer, sys_card = create_card_panel(top, padding_x=14, padding_y=12)
    sys_outer.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    tk.Label(sys_card, text="QURILMA VA SAQLASH MUHITI", bg=Palette.PANEL, fg=Palette.TEXT, font=("Segoe UI Semibold", 11)).pack(anchor="w", pady=(0, 8))
    try:
        user_name = getpass.getuser()
    except Exception:
        user_name = os.environ.get("USERNAME") or "Noma’lum"
    try:
        host_name = socket.gethostname()
    except OSError:
        host_name = "Noma’lum"
    for k, v in (
        ("Kompyuter nomi", host_name),
        ("Foydalanuvchi", user_name),
        ("Operatsion tizim", f"{platform.system()} {platform.release()}"),
        ("Python versiyasi", platform.python_version()),
        ("Faol ma’lumotlar jildi", str(app.database.database_path.parent)),
        ("Eski FIM manzili", str(legacy_data_home())),
    ):
        row = tk.Frame(sys_card, bg=Palette.CARD, highlightbackground=Palette.BORDER, highlightthickness=1)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=k, bg=Palette.CARD, fg=Palette.MUTED, font=("Segoe UI", 9)).pack(side="left", padx=10, pady=5)
        val_lbl = tk.Label(
            row, text=v, bg=Palette.CARD, fg=Palette.TEXT,
            font=("Consolas", 8), justify="right", anchor="e", wraplength=260,
        )
        val_lbl.pack(side="right", fill="x", expand=True, padx=10, pady=5)
        row.bind(
            "<Configure>",
            lambda e, target_lbl=val_lbl: target_lbl.configure(wraplength=max(140, e.width - 175)),
        )

    bottom_outer, bottom = create_card_panel(content, padding_x=14, padding_y=12)
    bottom_outer.pack(fill="both", expand=True)
    tk.Label(
        bottom, text="HUJJATLAR VA TEZKOR YORDAM", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(anchor="w", pady=(0, 6))
    about_desc = tk.Label(
        bottom,
        text=(
            "Integrex tanlangan jildlardagi fayllar yaxlitligini SHA-256 xeshlari orqali nazorat qiladi, "
            "o‘zgarishlarni HMAC zanjiri bilan imzolangan jurnalga yozadi va tasdiqlangan zaxira nusxalaridan "
            "foydalanuvchi roziligi bilan qayta tiklash imkonini beradi. Dastur zararli dasturlarni avtomatik "
            "bloklamaydi; u aniq audit va tiklash vositasidir."
        ),
        bg=Palette.PANEL, fg=Palette.MUTED, font=("Segoe UI", 9), wraplength=740, justify="left",
    )
    about_desc.pack(anchor="w", fill="x", pady=(0, 10))
    bottom.bind(
        "<Configure>",
        lambda e: about_desc.configure(wraplength=max(320, e.width - 28)),
    )
    btns = tk.Frame(bottom, bg=Palette.PANEL)
    btns.pack(fill="x")
    ttk.Button(btns, text="Foydalanish qo‘llanmasini ochish (F1)", style="Accent.TButton", command=app._show_help).pack(side="left", padx=(0, 8))
    ttk.Button(btns, text="Yaxlitlikni tekshirish (F8)", command=app._verify_integrity).pack(side="left", padx=(0, 8))
    ttk.Button(btns, text="Xavfsizlik markaziga o‘tish", command=lambda: app.show_screen("security")).pack(side="left")

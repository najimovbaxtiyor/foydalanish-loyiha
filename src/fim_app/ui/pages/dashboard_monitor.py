"""1-ekran (Boshqaruv paneli) va 2-ekran (Real vaqt monitoringi) sahifalari."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from fim_app.ui.theme import (
    Palette,
    create_card_panel,
    create_metric_card,
    create_page_header,
    create_scrollable_page,
)


def build_dashboard_page(app, parent: tk.Frame) -> None:
    content = create_scrollable_page(parent)
    create_page_header(
        content,
        "01 / UMUMIY NAZORAT",
        "Boshqaruv paneli",
        "Kuzatilayotgan jildni tanlash, etalon yaratish, real vaqt va fon kuzatuvini boshqarish hamda tizim yaxlitligini tezkor ko‘rish oynasi.",
        badge_text="ASOSIY NAZORAT",
    )

    cards = tk.Frame(content, bg=Palette.BG)
    cards.pack(fill="x", pady=(0, 12))
    for col in range(4):
        cards.grid_columnconfigure(col, weight=1, uniform="dash_metric")
    app.metric_files = create_metric_card(cards, "ETALON FAYLLAR", "0", "ETALON BAZASI", Palette.ACCENT, 0)
    app.metric_events = create_metric_card(cards, "JAMI HODISALAR", "0", "NAZORAT JURNALI", Palette.BLUE, 1)
    app.metric_integrity = create_metric_card(cards, "BAZA YAXLITLIGI", "Tekshirilmagan", "HMAC-SHA256", Palette.YELLOW, 2)
    app.metric_state = create_metric_card(cards, "KUZATUV HOLATI", "O‘chiq", "HAQIQIY VAQT", Palette.PURPLE, 3)

    ctrl_outer, ctrl = create_card_panel(content, padding_x=14, padding_y=12)
    ctrl_outer.pack(fill="x", pady=(0, 12))

    ctrl_head = tk.Frame(ctrl, bg=Palette.PANEL)
    ctrl_head.pack(fill="x", pady=(0, 8))
    tk.Label(
        ctrl_head, text="KUZATUVNI BOSHQARISH", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(side="left")
    tk.Label(
        ctrl_head, text="1. JILD  ·  2. ETALON  ·  3. KUZATUV",
        bg=Palette.PANEL, fg=Palette.MUTED, font=("Segoe UI", 8),
    ).pack(side="right")

    path_row = tk.Frame(ctrl, bg=Palette.PANEL)
    path_row.pack(fill="x", pady=(0, 8))
    tk.Label(
        path_row, text="TANLANGAN MANZIL", bg=Palette.PANEL, fg=Palette.MUTED,
        font=("Segoe UI Semibold", 8),
    ).pack(side="left", padx=(0, 8))
    ttk.Entry(path_row, textvariable=app.folder).pack(side="left", fill="x", expand=True)
    ttk.Button(path_row, text="Bitta fayl…", command=app._choose_single_file).pack(side="left", padx=(8, 0))
    ttk.Button(path_row, text="Bir nechta fayl…", command=app._choose_multiple_files).pack(side="left", padx=(6, 0))
    ttk.Button(path_row, text="Jildni tanlash  ↗", command=app._choose_folder).pack(side="left", padx=(6, 0))

    actions = tk.Frame(ctrl, bg=Palette.PANEL)
    actions.pack(fill="x", pady=(0, 8))
    ttk.Button(
        actions, text="①  Etalon yaratish (F2)", style="Accent.TButton",
        command=app._scan_baseline,
    ).pack(side="left", padx=(0, 8))
    ttk.Button(
        actions, text="▶  Kuzatuvni boshlash (F6)", style="Primary.TButton",
        command=app._start_monitor,
    ).pack(side="left", padx=(0, 8))
    ttk.Button(
        actions, text="■  Kuzatuvni to‘xtatish", style="Danger.TButton",
        command=app._stop_monitor,
    ).pack(side="left")

    ttk.Separator(ctrl, orient="horizontal").pack(fill="x", pady=(2, 8))

    bg_row1 = tk.Frame(ctrl, bg=Palette.PANEL)
    bg_row1.pack(fill="x", pady=(0, 6))
    ttk.Button(bg_row1, text="Fon kuzatuvini boshlash (F7)", command=app._start_background).pack(side="left", padx=(0, 6))
    ttk.Button(bg_row1, text="Fon kuzatuvini to‘xtatish", style="Danger.TButton", command=app._stop_background).pack(side="left", padx=(0, 6))
    ttk.Button(bg_row1, text="Fon qaydlarini ochish ↗", command=app._open_worker_log).pack(side="right")

    bg_row2 = tk.Frame(ctrl, bg=Palette.PANEL)
    bg_row2.pack(fill="x", pady=(0, 8))
    ttk.Button(bg_row2, text="Windows bilan avtomatik boshlash +", command=app._install_autostart).pack(side="left", padx=(0, 6))
    ttk.Button(bg_row2, text="Avtomatik boshlashni o‘chirish", command=app._remove_autostart).pack(side="left")

    backup_row = tk.Frame(ctrl, bg=Palette.PANEL)
    backup_row.pack(fill="x")
    ttk.Button(backup_row, text="Himoyalangan baza nusxasini saqlash", command=app._export_secure_backup).pack(side="left", padx=(0, 6))
    ttk.Button(backup_row, text="Zaxira arxivini tekshirish (F9)", command=app._verify_secure_backup).pack(side="left", padx=(0, 6))
    ttk.Button(backup_row, text="Yaxlitlikni tekshirish (F8)", command=app._verify_integrity).pack(side="right")

    lower = tk.Frame(content, bg=Palette.BG)
    lower.pack(fill="both", expand=True)
    lower.grid_columnconfigure(0, weight=3)
    lower.grid_columnconfigure(1, weight=2)
    lower.grid_rowconfigure(0, weight=1)

    recent_outer, recent_inner = create_card_panel(lower, padding_x=14, padding_y=12)
    recent_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 6))

    recent_head = tk.Frame(recent_inner, bg=Palette.PANEL)
    recent_head.pack(fill="x", pady=(0, 8))
    tk.Label(
        recent_head, text="SO‘NGGI XAVFSIZLIK HODISALARI", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(side="left")
    ttk.Button(
        recent_head, text="To‘liq jurnalni ochish →",
        command=lambda: app.show_screen("events"),
    ).pack(side="right")

    table_wrap = tk.Frame(recent_inner, bg=Palette.PANEL)
    table_wrap.pack(fill="both", expand=True)
    cols = ("time", "type", "risk", "path")
    app.dashboard_events_table = ttk.Treeview(table_wrap, columns=cols, show="headings", selectmode="browse", height=6)
    for col, title, width in (
        ("time", "SANA VA VAQT", 135),
        ("type", "HODISA TURI", 150),
        ("risk", "XAVF", 90),
        ("path", "FAYL MANZILI", 240),
    ):
        app.dashboard_events_table.heading(col, text=title)
        app.dashboard_events_table.column(col, width=width, minwidth=75, anchor="w", stretch=(col == "path"))
    y_scr = ttk.Scrollbar(table_wrap, orient="vertical", command=app.dashboard_events_table.yview)
    x_scr = ttk.Scrollbar(table_wrap, orient="horizontal", command=app.dashboard_events_table.xview)
    app.dashboard_events_table.configure(yscrollcommand=y_scr.set, xscrollcommand=x_scr.set)
    app.dashboard_events_table.grid(row=0, column=0, sticky="nsew")
    y_scr.grid(row=0, column=1, sticky="ns")
    x_scr.grid(row=1, column=0, sticky="ew")
    table_wrap.grid_rowconfigure(0, weight=1)
    table_wrap.grid_columnconfigure(0, weight=1)
    app.dashboard_events_table.tag_configure("critical", foreground="#ff7188", background="#281b2a")
    app.dashboard_events_table.tag_configure("high", foreground="#ff9b72")
    app.dashboard_events_table.tag_configure("medium", foreground=Palette.YELLOW)
    app.dashboard_events_table.tag_configure("low", foreground=Palette.ACCENT)
    app.dashboard_events_table.tag_configure("unknown", foreground=Palette.MUTED)
    app.dashboard_events_table.bind("<Double-1>", lambda _e: app.show_screen("events"))

    summary_outer, summary_inner = create_card_panel(lower, padding_x=14, padding_y=12)
    summary_outer.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    tk.Label(
        summary_inner, text="HIMOYA QATLAMLARI HOLATI", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(anchor="w", pady=(0, 8))

    app.dashboard_layer_labels = {}
    for key, label_text in (
        ("baseline_hmac", "Etalon HMAC-SHA256"),
        ("event_chain", "Jurnal HMAC zanjiri va Guard"),
        ("key_status", "Kriptografik kalit himoyasi"),
        ("baseline_root", "Bog‘langan etalon jildi"),
        ("backup_count", "SHA-256 zaxira nusxalari"),
    ):
        row = tk.Frame(summary_inner, bg=Palette.CARD, highlightbackground=Palette.BORDER, highlightthickness=1)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=label_text, bg=Palette.CARD, fg=Palette.MUTED, font=("Segoe UI", 9)).pack(
            side="left", padx=10, pady=7
        )
        val_lbl = tk.Label(row, text="Tekshirilmoqda…", bg=Palette.CARD, fg=Palette.TEXT, font=("Segoe UI Semibold", 9))
        val_lbl.pack(side="right", padx=10, pady=7)
        app.dashboard_layer_labels[key] = val_lbl

    nav_btns = tk.Frame(summary_inner, bg=Palette.PANEL)
    nav_btns.pack(fill="x", pady=(10, 0))
    ttk.Button(nav_btns, text="Xavfsizlik markazi →", command=lambda: app.show_screen("security")).pack(side="left")
    ttk.Button(nav_btns, text="Zaxira nusxalari →", command=lambda: app.show_screen("backup")).pack(side="right")


def build_monitor_page(app, parent: tk.Frame) -> None:
    content = create_scrollable_page(parent)
    create_page_header(
        content,
        "02 / JONLI KUZATUV",
        "Real vaqt monitoringi",
        "Watchdog asosidagi oyna kuzatuvi va mustaqil fon jarayoni holati, jonli hodisalar oqimi hamda texnik qaydlarni kuzatish sahifasi.",
        badge_text="WATCHDOG · HAQIQIY VAQT",
    )

    cards = tk.Frame(content, bg=Palette.BG)
    cards.pack(fill="x", pady=(0, 12))
    for col in range(3):
        cards.grid_columnconfigure(col, weight=1, uniform="mon_metric")
    app.mon_card_local = create_metric_card(cards, "OYNA KUZATUVI", "O‘chiq", "FileMonitor (Watchdog)", Palette.ACCENT, 0, total_columns=3)
    app.mon_card_bg = create_metric_card(cards, "FON KUZATUVI", "Tekshirilmoqda", "Mustaqil Windows jarayoni", Palette.BLUE, 1, total_columns=3)
    app.mon_card_debounce = create_metric_card(cards, "DEBOUNCE / NAVBAT", "0.5 s", "Maks. 256 hodisa taymeri", Palette.PURPLE, 2, total_columns=3)

    ctrl_outer, ctrl = create_card_panel(content, padding_x=14, padding_y=12)
    ctrl_outer.pack(fill="x", pady=(0, 12))

    folder_row = tk.Frame(ctrl, bg=Palette.PANEL)
    folder_row.pack(fill="x", pady=(0, 8))
    tk.Label(folder_row, text="KUZATILADIGAN MANZIL", bg=Palette.PANEL, fg=Palette.MUTED, font=("Segoe UI Semibold", 8)).pack(side="left", padx=(0, 8))
    ttk.Entry(folder_row, textvariable=app.folder).pack(side="left", fill="x", expand=True)
    ttk.Button(folder_row, text="Bitta fayl…", command=app._choose_single_file).pack(side="left", padx=(8, 0))
    ttk.Button(folder_row, text="Bir nechta fayl…", command=app._choose_multiple_files).pack(side="left", padx=(6, 0))
    ttk.Button(folder_row, text="Jildni tanlash  ↗", command=app._choose_folder).pack(side="left", padx=(6, 0))

    btn_row1 = tk.Frame(ctrl, bg=Palette.PANEL)
    btn_row1.pack(fill="x", pady=(0, 6))
    ttk.Button(btn_row1, text="▶  Oyna kuzatuvini boshlash (F6)", style="Accent.TButton", command=app._start_monitor).pack(side="left", padx=(0, 8))
    ttk.Button(btn_row1, text="■  To‘xtatish (Shift+F6)", style="Danger.TButton", command=app._stop_monitor).pack(side="left", padx=(0, 8))
    ttk.Button(btn_row1, text="Yangilash (F5)", command=app._refresh_monitor_page).pack(side="right")

    btn_row2 = tk.Frame(ctrl, bg=Palette.PANEL)
    btn_row2.pack(fill="x")
    ttk.Button(btn_row2, text="Fon kuzatuvini boshlash (F7)", command=app._start_background).pack(side="left", padx=(0, 8))
    ttk.Button(btn_row2, text="Fon kuzatuvini to‘xtatish", style="Danger.TButton", command=app._stop_background).pack(side="left")

    body = tk.Frame(content, bg=Palette.BG)
    body.pack(fill="both", expand=True)
    body.grid_rowconfigure(0, weight=3)
    body.grid_rowconfigure(1, weight=2)
    body.grid_columnconfigure(0, weight=1)

    feed_outer, feed_inner = create_card_panel(body, padding_x=14, padding_y=12)
    feed_outer.grid(row=0, column=0, sticky="nsew", pady=(0, 10))
    tk.Label(
        feed_inner, text="REAL VAQT VA MONITORING HODISALARI OQIMI", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(anchor="w", pady=(0, 8))

    feed_wrap = tk.Frame(feed_inner, bg=Palette.PANEL)
    feed_wrap.pack(fill="both", expand=True)
    cols = ("time", "type", "risk", "path", "hash")
    app.monitor_table = ttk.Treeview(feed_wrap, columns=cols, show="headings", selectmode="browse", height=6)
    for col, title, width in (
        ("time", "SANA VA VAQT", 145),
        ("type", "HODISA TURI", 170),
        ("risk", "XAVF DARAJASI", 105),
        ("path", "FAYL MANZILI", 300),
        ("hash", "YANGI SHA-256", 200),
    ):
        app.monitor_table.heading(col, text=title)
        app.monitor_table.column(col, width=width, minwidth=75, anchor="w", stretch=(col == "path"))
    y_scr = ttk.Scrollbar(feed_wrap, orient="vertical", command=app.monitor_table.yview)
    x_scr = ttk.Scrollbar(feed_wrap, orient="horizontal", command=app.monitor_table.xview)
    app.monitor_table.configure(yscrollcommand=y_scr.set, xscrollcommand=x_scr.set)
    app.monitor_table.grid(row=0, column=0, sticky="nsew")
    y_scr.grid(row=0, column=1, sticky="ns")
    x_scr.grid(row=1, column=0, sticky="ew")
    feed_wrap.grid_rowconfigure(0, weight=1)
    feed_wrap.grid_columnconfigure(0, weight=1)
    app.monitor_table.tag_configure("critical", foreground="#ff7188", background="#281b2a")
    app.monitor_table.tag_configure("high", foreground="#ff9b72")
    app.monitor_table.tag_configure("medium", foreground=Palette.YELLOW)
    app.monitor_table.tag_configure("low", foreground=Palette.ACCENT)
    app.monitor_table.tag_configure("unknown", foreground=Palette.MUTED)

    log_outer, log_inner = create_card_panel(body, padding_x=14, padding_y=12)
    log_outer.grid(row=1, column=0, sticky="nsew")
    log_head = tk.Frame(log_inner, bg=Palette.PANEL)
    log_head.pack(fill="x", pady=(0, 6))
    tk.Label(
        log_head, text="FON KUZATUVI TEXNIK QAYDLARI (worker.log)", bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 10),
    ).pack(side="left")
    ttk.Button(log_head, text="Faylni ochish ↗", command=app._open_worker_log).pack(side="right")
    ttk.Button(log_head, text="Qaydlarni o‘qish", command=app._refresh_worker_log_preview).pack(side="right", padx=(0, 8))

    log_wrap = tk.Frame(log_inner, bg=Palette.PANEL)
    log_wrap.pack(fill="both", expand=True)
    app.worker_log_text = tk.Text(
        log_wrap, height=5, wrap="none", bg=Palette.CARD, fg=Palette.MUTED,
        relief="flat", font=("Consolas", 9), padx=10, pady=8,
    )
    log_scroll_y = ttk.Scrollbar(log_wrap, orient="vertical", command=app.worker_log_text.yview)
    log_scroll_x = ttk.Scrollbar(log_wrap, orient="horizontal", command=app.worker_log_text.xview)
    app.worker_log_text.configure(yscrollcommand=log_scroll_y.set, xscrollcommand=log_scroll_x.set, state="disabled")
    app.worker_log_text.grid(row=0, column=0, sticky="nsew")
    log_scroll_y.grid(row=0, column=1, sticky="ns")
    log_scroll_x.grid(row=1, column=0, sticky="ew")
    log_wrap.grid_rowconfigure(0, weight=1)
    log_wrap.grid_columnconfigure(0, weight=1)

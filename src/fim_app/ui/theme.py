"""Integrex (FIM) Tkinter/ttk yagona to‘q rangli dizayn mavzusi, DPI mosligi va yordamchi komponentlar."""
from __future__ import annotations

import ctypes
import os
import tkinter as tk
from tkinter import ttk


class Palette:
    BG = "#0a0f1c"
    SIDEBAR = "#0d1626"
    PANEL = "#111c2e"
    PANEL_ALT = "#16243a"
    CARD = "#142136"
    BORDER = "#26364d"
    TEXT = "#e8eff8"
    MUTED = "#8fa3bd"
    DIM = "#627692"
    ACCENT = "#36c7a0"
    BLUE = "#5b8def"
    YELLOW = "#e8bd62"
    RED = "#ff657a"
    PURPLE = "#9f8eff"


def enable_windows_dpi_awareness() -> None:
    """Windows 10/11 da 100%/125%/150% DPI masshtabda shrift va oynalarni tiniq saqlaydi."""
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
        return
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except (AttributeError, OSError):
        pass


def configure_styles(root: tk.Tk) -> None:
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", font=("Segoe UI", 10), background=Palette.BG, foreground=Palette.TEXT)
    style.configure(
        "Treeview",
        background=Palette.PANEL,
        fieldbackground=Palette.PANEL,
        foreground=Palette.TEXT,
        rowheight=32,
        borderwidth=0,
        font=("Segoe UI", 9),
    )
    style.configure(
        "Treeview.Heading",
        background=Palette.PANEL_ALT,
        foreground=Palette.MUTED,
        font=("Segoe UI Semibold", 9),
        relief="flat",
        padding=(10, 8),
    )
    style.map(
        "Treeview",
        background=[("selected", "#24476a")],
        foreground=[("selected", "#ffffff")],
    )
    style.configure(
        "TButton",
        padding=(12, 8),
        background=Palette.PANEL_ALT,
        foreground=Palette.TEXT,
        borderwidth=0,
        focusthickness=0,
        font=("Segoe UI Semibold", 9),
    )
    style.map(
        "TButton",
        background=[("active", "#263b58"), ("disabled", "#172235")],
        foreground=[("disabled", "#64748b")],
    )
    style.configure(
        "Accent.TButton",
        background=Palette.ACCENT,
        foreground="#071711",
        font=("Segoe UI Semibold", 9),
        padding=(13, 8),
    )
    style.map("Accent.TButton", background=[("active", "#55d9b5")])
    style.configure(
        "Primary.TButton",
        background=Palette.BLUE,
        foreground="#ffffff",
        font=("Segoe UI Semibold", 9),
        padding=(13, 8),
    )
    style.map("Primary.TButton", background=[("active", "#739ff3")])
    style.configure(
        "Danger.TButton",
        background="#422333",
        foreground="#ff9aaa",
        font=("Segoe UI Semibold", 9),
        padding=(12, 8),
    )
    style.map("Danger.TButton", background=[("active", "#5a2b3e")])
    style.configure(
        "TEntry",
        fieldbackground=Palette.PANEL_ALT,
        foreground=Palette.TEXT,
        insertcolor=Palette.TEXT,
        padding=8,
        borderwidth=0,
    )
    style.configure(
        "TCombobox",
        fieldbackground=Palette.PANEL_ALT,
        background=Palette.PANEL_ALT,
        foreground=Palette.TEXT,
        arrowcolor=Palette.MUTED,
        padding=7,
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", Palette.PANEL_ALT)],
        foreground=[("readonly", Palette.TEXT)],
    )
    style.configure(
        "TCheckbutton",
        background=Palette.PANEL,
        foreground=Palette.TEXT,
        font=("Segoe UI", 10),
    )
    style.map("TCheckbutton", background=[("active", Palette.PANEL)])
    style.configure(
        "TSpinbox",
        fieldbackground=Palette.PANEL_ALT,
        background=Palette.PANEL_ALT,
        foreground=Palette.TEXT,
        arrowcolor=Palette.MUTED,
        padding=7,
    )
    style.configure(
        "Vertical.TScrollbar",
        background=Palette.PANEL_ALT,
        troughcolor=Palette.PANEL,
        bordercolor=Palette.PANEL,
        arrowcolor=Palette.MUTED,
    )
    style.configure(
        "Horizontal.TScrollbar",
        background=Palette.PANEL_ALT,
        troughcolor=Palette.PANEL,
        bordercolor=Palette.PANEL,
        arrowcolor=Palette.MUTED,
    )
    style.configure("TNotebook", background=Palette.BG, borderwidth=0)
    style.configure(
        "TNotebook.Tab",
        background=Palette.PANEL_ALT,
        foreground=Palette.MUTED,
        padding=(13, 9),
        font=("Segoe UI Semibold", 9),
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", Palette.PANEL), ("active", "#20334c")],
        foreground=[("selected", Palette.ACCENT), ("active", Palette.TEXT)],
    )


def _find_scroll_target(widget: tk.Misc | None) -> tk.Canvas | None:
    """Kursor ostidagi vidjetdan yuqoriga yurib, mos skroll Canvas'ini topadi."""
    curr = widget
    while curr is not None:
        if isinstance(curr, (ttk.Treeview, tk.Text, tk.Listbox, ttk.Combobox)):
            return None
        candidate = getattr(curr, "_integrex_scroll_canvas", None)
        if candidate is not None:
            return candidate
        curr = getattr(curr, "master", None)
    return None


def _scroll_canvas_for_event(canvas: tk.Canvas, event) -> bool:
    """Windows (<MouseWheel>) va Linux (<Button-4>/<Button-5>) g‘ildirak hodisasini xavfsiz aylantiradi."""
    try:
        if not canvas.winfo_exists() or not canvas.winfo_ismapped():
            return False
        inner = getattr(canvas, "_integrex_scroll_inner", None)
        if inner is not None and inner.winfo_reqheight() <= canvas.winfo_height() + 2:
            return False
    except tk.TclError:
        return False

    num = getattr(event, "num", None)
    delta = getattr(event, "delta", 0)
    if num == 4:
        canvas.yview_scroll(-2, "units")
        return True
    if num == 5:
        canvas.yview_scroll(2, "units")
        return True
    if delta:
        steps = -int(delta / 120) * 2 if abs(delta) >= 120 else (-1 if delta > 0 else 1)
        if steps != 0:
            canvas.yview_scroll(steps, "units")
            return True
    return False


def _dispatch_mousewheel(event) -> None:
    widget = getattr(event, "widget", None)
    if widget is None:
        return
    canvas = _find_scroll_target(widget)
    if canvas is None:
        return
    _scroll_canvas_for_event(canvas, event)


def install_scroll_router(root: tk.Misc) -> None:
    """Bitta global sichqoncha g‘ildiragi yo‘naltiruvchisini takrorlanmasdan o‘rnatadi."""
    toplevel = root.winfo_toplevel()
    if getattr(toplevel, "_integrex_scroll_router_installed", False):
        return
    toplevel._integrex_scroll_router_installed = True
    toplevel.bind_all("<MouseWheel>", _dispatch_mousewheel, add="+")
    toplevel.bind_all("<Button-4>", _dispatch_mousewheel, add="+")
    toplevel.bind_all("<Button-5>", _dispatch_mousewheel, add="+")


def register_scrollable_canvas(canvas: tk.Canvas, inner: tk.Frame) -> None:
    """Canvas va uning ichki konteynerini global skroll yo‘naltiruvchisiga bog‘laydi."""
    canvas._integrex_scroll_canvas = canvas
    canvas._integrex_scroll_inner = inner
    inner._integrex_scroll_canvas = canvas
    install_scroll_router(canvas)


def create_scrollable_page(parent: tk.Frame) -> tk.Frame:
    """Sahifani katta oynada to‘liq cho‘ziladigan, kichik ekran/DPI da esa scroll qilinadigan qiladi."""
    parent.grid_rowconfigure(0, weight=1)
    parent.grid_columnconfigure(0, weight=1)

    canvas = tk.Canvas(parent, bg=Palette.BG, highlightthickness=0, bd=0)
    vscroll = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=vscroll.set)
    canvas.grid(row=0, column=0, sticky="nsew")
    vscroll.grid(row=0, column=1, sticky="ns")
    vscroll.grid_remove()

    inner = tk.Frame(canvas, bg=Palette.BG)
    window_id = canvas.create_window((0, 0), window=inner, anchor="nw")

    def _sync_scroll(_event=None) -> None:
        c_w = canvas.winfo_width()
        c_h = canvas.winfo_height()
        if c_w <= 1 or c_h <= 1:
            return
        req_h = max(inner.winfo_reqheight(), 1)
        target_h = max(c_h, req_h)
        canvas.itemconfigure(window_id, width=c_w, height=target_h)
        canvas.configure(scrollregion=(0, 0, c_w, target_h))
        if req_h > c_h + 2:
            vscroll.grid()
        else:
            vscroll.grid_remove()
            canvas.yview_moveto(0.0)

    canvas.bind("<Configure>", _sync_scroll)
    inner.bind("<Configure>", _sync_scroll)
    register_scrollable_canvas(canvas, inner)
    return inner



def create_page_header(
    parent: tk.Widget,
    eyebrow: str,
    title: str,
    subtitle: str,
    badge_text: str | None = None,
    badge_fg: str = Palette.ACCENT,
) -> tk.Frame:
    header = tk.Frame(parent, bg=Palette.BG)
    header.pack(fill="x", pady=(0, 12))
    left = tk.Frame(header, bg=Palette.BG)
    left.pack(side="left", fill="x", expand=True)
    tk.Label(
        left, text=eyebrow, bg=Palette.BG, fg=Palette.ACCENT,
        font=("Segoe UI Semibold", 8),
    ).pack(anchor="w")
    tk.Label(
        left, text=title, bg=Palette.BG, fg=Palette.TEXT,
        font=("Segoe UI Semibold", 17),
    ).pack(anchor="w", pady=(2, 2))
    subtitle_label = tk.Label(
        left, text=subtitle, bg=Palette.BG, fg=Palette.MUTED,
        font=("Segoe UI", 9), justify="left", wraplength=760,
    )
    subtitle_label.pack(anchor="w", fill="x")
    left.bind(
        "<Configure>",
        lambda e: subtitle_label.configure(wraplength=max(280, e.width - 16)),
    )
    if badge_text:
        tk.Label(
            header, text=badge_text, bg=Palette.PANEL_ALT, fg=badge_fg,
            padx=10, pady=5, font=("Segoe UI Semibold", 8),
        ).pack(side="right", anchor="n", padx=(10, 0), pady=(4, 0))
    return header


def create_metric_card(
    parent: tk.Widget,
    title: str,
    value: str,
    subtitle: str,
    accent: str,
    column: int,
    total_columns: int = 4,
    *,
    font_size: int = 16,
) -> tk.Label:
    card = tk.Frame(
        parent,
        bg=Palette.PANEL,
        highlightbackground=Palette.BORDER,
        highlightthickness=1,
    )
    card.grid(
        row=0,
        column=column,
        sticky="nsew",
        padx=(0 if column == 0 else 5, 5 if column < total_columns - 1 else 0),
    )
    tk.Frame(card, bg=accent, height=3).pack(fill="x")
    tk.Label(
        card, text=title, bg=Palette.PANEL, fg=Palette.MUTED,
        font=("Segoe UI Semibold", 8),
    ).pack(anchor="w", padx=12, pady=(8, 3))
    label = tk.Label(
        card, text=value, bg=Palette.PANEL, fg=Palette.TEXT,
        font=("Segoe UI Semibold", font_size), anchor="w", justify="left", wraplength=240,
    )
    label.pack(anchor="w", fill="x", padx=12)
    card.bind(
        "<Configure>",
        lambda e, target_lbl=label: target_lbl.configure(wraplength=max(120, e.width - 24)),
    )
    tk.Label(
        card, text=subtitle, bg=Palette.PANEL, fg=Palette.DIM,
        font=("Segoe UI", 8),
    ).pack(anchor="w", padx=12, pady=(3, 8))
    return label


def create_card_panel(parent: tk.Widget, padding_x: int = 14, padding_y: int = 12) -> tuple[tk.Frame, tk.Frame]:
    outer = tk.Frame(
        parent,
        bg=Palette.PANEL,
        highlightbackground=Palette.BORDER,
        highlightthickness=1,
    )
    inner = tk.Frame(outer, bg=Palette.PANEL)
    inner.pack(fill="both", expand=True, padx=padding_x, pady=padding_y)
    return outer, inner

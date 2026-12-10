"""FIM ilovasining ishga tushirish nuqtasi."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from fim_app.config.settings import APP_DATA_DIR, DATABASE_PATH, legacy_data_home
from fim_app.security.baseline import BaselineIntegrity
from fim_app.security.migration import (
    MigrationCandidate,
    MigrationResult,
    _key_filename,
    detect_legacy_migration_candidate,
    migrate_legacy_data,
)
from fim_app.storage.database import Database


def _ask_migration_consent(candidate: MigrationCandidate) -> bool | None:
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.withdraw()
    try:
        return messagebox.askyesnocancel(
            "Integrex (FIM) — Eski ma’lumotlarni ko‘chirish",
            (
                f"Oldingi dastur ma’lumotlari topildi:\n{candidate.legacy_dir}\n"
                f"Zaxira fayllari soni: {candidate.backup_files_count}\n\n"
                f"Yangi Integrex manziliga xavfsiz nusxa ko‘chirishni xohlaysizmi?\n{candidate.target_dir}\n\n"
                "• Ha — etalon, jurnal, kalit va zaxiralar yaxlitligi tekshirilib ko‘chiriladi "
                "(eski FIM jildi o‘chirilmaydi).\n"
                "• Yo‘q — eski ma’lumotlarni ko‘chirmasdan yangi bo‘sh baza bilan boshlash.\n"
                "• Bekor qilish — hech qanday yangi baza yaratmasdan dasturni yopish."
            ),
            parent=root,
        )
    finally:
        root.destroy()


def _show_migration_info(result: MigrationResult) -> None:
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.withdraw()
    try:
        messagebox.showinfo(
            "Integrex (FIM) — Migratsiya yakunlandi",
            (
                "Eski ma’lumotlar muvaffaqiyatli va xavfsiz ko‘chirildi.\n\n"
                f"Etalon yozuvlari: {result.baseline_count}\n"
                f"Jurnal hodisalari: {result.event_count}\n"
                f"Zaxira fayllari: {result.backup_count}\n\n"
                f"Eski FIM jildi o‘zgarishsiz qoldirildi:\n{result.legacy_dir}"
            ),
            parent=root,
        )
    finally:
        root.destroy()


def _show_migration_error(candidate: MigrationCandidate, exc: Exception) -> None:
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.withdraw()
    try:
        messagebox.showerror(
            "Integrex (FIM) — Migratsiya xatoligi",
            (
                f"Eski ma’lumotlarni ko‘chirib bo‘lmadi:\n{exc}\n\n"
                f"Eski FIM jildi ({candidate.legacy_dir}) o‘zgarishsiz qoldirildi va "
                "yangi bo‘sh baza yaratilmadi."
            ),
            parent=root,
        )
    finally:
        root.destroy()


def prepare_startup_database(
    database_path: str | Path | None = None,
    *,
    legacy_dir: str | Path | None = None,
    target_dir: str | Path | None = None,
    consent_prompt: Callable[[MigrationCandidate], bool | None] | None = None,
    on_info: Callable[[MigrationResult], None] | None = None,
    on_error: Callable[[MigrationCandidate, Exception], None] | None = None,
) -> Database | None:
    target_path = Path(database_path) if database_path is not None else DATABASE_PATH
    resolved_target_dir = Path(target_dir) if target_dir is not None else (
        target_path.parent if database_path is not None else APP_DATA_DIR
    )
    resolved_legacy_dir = Path(legacy_dir) if legacy_dir is not None else legacy_data_home()

    candidate = detect_legacy_migration_candidate(
        legacy_dir=resolved_legacy_dir,
        target_dir=resolved_target_dir,
    )
    if candidate is not None:
        consent = (consent_prompt or _ask_migration_consent)(candidate)
        if consent is None:
            return None
        if consent:
            try:
                result = migrate_legacy_data(candidate.legacy_dir, candidate.target_dir)
            except Exception as exc:
                (on_error or _show_migration_error)(candidate, exc)
                return None
            (on_info or _show_migration_info)(result)

    key_path = resolved_target_dir / _key_filename()
    database = Database(target_path, integrity=BaselineIntegrity(key_path))
    database.initialize()
    return database


def main() -> None:
    database = prepare_startup_database()
    if database is None:
        return
    from fim_app.ui.app import FIMDashboard

    FIMDashboard(database).run()

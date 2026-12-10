"""Monitoring hodisalarini xavfsiz, atomik UTF-8 CSV hisobotga eksport qiliş."""
from __future__ import annotations

import csv
import os
import tempfile
from pathlib import Path
from fim_app.core.hash_engine import has_reparse_component
from fim_app.storage.database import Database
from fim_app.core.risk import classify_event_risk


def _safe_spreadsheet_cell(value):
    """Excel/LibreOffice formula injection'ni oldini oliş uçun xavfli matnni neytrallaydi."""
    if not isinstance(value, str):
        return value
    stripped = value.lstrip()
    if stripped.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


class ReportExporter:
    def __init__(self, database: Database) -> None:
        self.database = database

    def export_csv(self, destination: str | Path) -> None:
        """Hisobotni vaqtinçalik faylga yozib, muvaffaqiyatli bölgaç atomik almaştiradi."""
        target = Path(os.path.abspath(os.path.expanduser(os.fspath(destination))))
        # Never overwrite the live database, its SQLite sidecars, or HMAC key.
        db_path = Path(self.database.database_path)
        protected_paths = (
            db_path,
            db_path.with_name(db_path.name + "-wal"),
            db_path.with_name(db_path.name + "-shm"),
            db_path.with_name(db_path.name + "-journal"),
            self.database.signature_path,
            self.database._event_guard_path,
            Path(self.database.integrity.key_path),
        )
        target_key = os.path.normcase(str(target))
        if any(target_key == os.path.normcase(os.path.abspath(os.fspath(item))) for item in protected_paths):
            raise PermissionError(f"CSV hisobot himoyalangan FIM fayli ustiga yozilmaydi: {target}")
        backup_path = os.path.normcase(str(db_path.parent / "backups"))
        try:
            inside_backups = os.path.commonpath((target_key, backup_path)) == backup_path
        except ValueError:
            inside_backups = False  # Different Windows drives.
        if inside_backups:
            raise PermissionError(f"CSV hisobot zaxira omboriga yozilmaydi: {target}")
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"Hisobot manzili katalog: {target}")
        if has_reparse_component(target):
            raise PermissionError(f"Hisobot manzili yoki ota katalogi ramziy havola/reparse bölişi mumkin emas: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(target):
            raise PermissionError(f"Hisobot manzili maxsus yönaltirilgan manzilga almaştirildi: {target}")
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", newline="", encoding="utf-8-sig") as stream:
                columns = [
                    ("Hodisa raqami", "id"),
                    ("Sana va vaqt", "created_at"),
                    ("Hodisa turi", "event_type"),
                    ("Xavf darajasi", "risk_level"),
                    ("Fayl manzili", "path"),
                    ("Oldingi SHA-256 xeşi", "old_sha256"),
                    ("Yangi SHA-256 xeşi", "new_sha256"),
                    ("Izoh", "details"),
                ]
                writer = csv.DictWriter(
                    stream,
                    fieldnames=[label for label, _key in columns],
                    extrasaction="ignore",
                    lineterminator="\r\n",
                )
                writer.writeheader()
                event_labels = {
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
                    "BACKGROUND_STOPPED": "Fon kuzatuvi töxtatildi",
                    "BACKGROUND_STOP_REQUESTED": "Fon kuzatuvini töxtatiş söraldi",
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
                }
                for row in self.database.iter_events(batch_size=512):
                    event_type = str(row.get("event_type") or "")
                    risk = classify_event_risk(event_type)
                    values = {
                        "id": row.get("id"),
                        "created_at": row.get("created_at"),
                        "event_type": event_labels.get(event_type, "BOŞQA HODISA"),
                        "risk_level": {"KRITIK": "JIDDIY", "O'RTA": "ÖRTA", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk),
                        "path": row.get("path"),
                        "old_sha256": row.get("old_sha256"),
                        "new_sha256": row.get("new_sha256"),
                        "details": row.get("details"),
                    }
                    writer.writerow({
                        label: _safe_spreadsheet_cell(values.get(key))
                        for label, key in columns
                    })
                stream.flush()
                os.fsync(stream.fileno())
            if has_reparse_component(target):
                raise PermissionError(f"Hisobot manzili yoziş vaqtida maxsus yönaltirilgan manzilga almaştirildi: {target}")
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)

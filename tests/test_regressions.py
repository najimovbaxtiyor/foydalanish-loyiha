"""Regression tests for high-risk FIM operations."""
from pathlib import Path

import pytest

from fim_app.config.preferences import AppPreferences, load_preferences
from fim_app.core.monitor import FileMonitor
from fim_app.reports.exporter import ReportExporter
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_export_cannot_overwrite_sqlite_or_key(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", str(tmp_path / "example.txt"))
    exporter = ReportExporter(database)
    original = database.database_path.read_bytes()
    for forbidden in (database.database_path, database.integrity.key_path):
        with pytest.raises(PermissionError):
            exporter.export_csv(forbidden)
    assert database.database_path.read_bytes() == original
    assert database.verify_journal_integrity()


def test_export_cannot_write_into_backup_storage(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    with pytest.raises(PermissionError):
        ReportExporter(database).export_csv(tmp_path / "backups" / "report.csv")


def test_bad_numeric_preference_falls_back_to_defaults(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    settings.write_text('{"event_display_limit": 1e999}', encoding="utf-8")
    assert load_preferences(settings) == AppPreferences()


def test_startup_reconciliation_continues_past_bad_symlink(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "normal.txt"
    target.write_text("original", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    from fim_app.core.hash_engine import calculate_sha256
    database.set_baseline(str(target.resolve()), calculate_sha256(target))
    link = watched / "bad-link"
    try:
        link.symlink_to(tmp_path / "missing-outside")
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are unavailable")
    target.write_text("changed", encoding="utf-8")
    monitor = FileMonitor(watched, database)
    queued = []
    monitor._queue = lambda event_type, path, delay=None: queued.append((event_type, path))
    monitor._reconcile_startup_state()
    assert ("MODIFIED", str(target.resolve())) in queued
    monitor.stop()

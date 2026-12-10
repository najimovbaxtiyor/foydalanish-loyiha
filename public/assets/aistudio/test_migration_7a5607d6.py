import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from fim_app.core.backups import BackupStore
from fim_app.main import prepare_startup_database
from fim_app.security.baseline import BaselineIntegrity
from fim_app.security.migration import (
    _key_filename,
    detect_legacy_migration_candidate,
    migrate_legacy_data,
)
from fim_app.storage.database import Database


def _seed_legacy_environment(tmp_path: Path) -> tuple[Path, Path, Path, Path, str, bytes]:
    legacy_dir = tmp_path / "FIM"
    target_dir = tmp_path / "Integrex"
    watched = tmp_path / "watched"
    watched.mkdir(parents=True)

    sample = watched / "config.ini"
    sample_bytes = b"setting=secure\n"
    sample.write_bytes(sample_bytes)
    digest = hashlib.sha256(sample_bytes).hexdigest()

    key_path = legacy_dir / _key_filename()
    legacy_db_path = legacy_dir / "fim.db"
    database = Database(legacy_db_path, BaselineIntegrity(key_path))
    database.initialize()
    database.replace_baseline(
        [
            {
                "path": str(sample.resolve()),
                "sha256": digest,
                "size": sample.stat().st_size,
                "mtime_ns": sample.stat().st_mtime_ns,
            }
        ],
        root=watched,
    )
    database.add_event("BASELINE_CREATED", str(watched), details="Boshlangich etalon")

    backups = BackupStore(legacy_dir / "backups")
    backups.store_file(sample, digest)

    return legacy_dir, target_dir, watched, sample, digest, sample_bytes


def test_detect_legacy_migration_candidate_respects_existing_target(tmp_path: Path) -> None:
    legacy_dir, target_dir, _watched, _sample, _digest, _bytes = _seed_legacy_environment(tmp_path)

    candidate = detect_legacy_migration_candidate(legacy_dir=legacy_dir, target_dir=target_dir)
    assert candidate is not None
    assert candidate.legacy_dir == legacy_dir
    assert candidate.target_dir == target_dir
    assert candidate.backup_files_count == 1

    target_dir.mkdir(parents=True)
    (target_dir / "fim.db").write_bytes(b"existing")
    assert detect_legacy_migration_candidate(legacy_dir=legacy_dir, target_dir=target_dir) is None


def test_migrate_legacy_data_consolidates_wal_rebinds_guard_and_preserves_legacy(tmp_path: Path) -> None:
    legacy_dir, target_dir, watched, sample, digest, _bytes = _seed_legacy_environment(tmp_path)
    legacy_db_path = legacy_dir / "fim.db"
    legacy_key_path = legacy_dir / _key_filename()

    # Keep a read lock open so the new event stays in fim.db-wal instead of truncating into fim.db.
    reader = sqlite3.connect(legacy_db_path)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM events").fetchone()
        legacy_db = Database(legacy_db_path, BaselineIntegrity(legacy_key_path))
        legacy_db.add_event("MODIFIED", str(sample.resolve()), digest, digest, details="WAL hodisasi")
        wal_path = legacy_dir / "fim.db-wal"
        assert wal_path.is_file() and wal_path.stat().st_size > 0

        legacy_snapshot = {
            path.relative_to(legacy_dir): path.read_bytes()
            for path in sorted(legacy_dir.rglob("*"))
            if path.is_file() and path.name not in {"fim.db-wal", "fim.db-shm"}
        }

        result = migrate_legacy_data(legacy_dir=legacy_dir, target_dir=target_dir)
        # Migratsiya jarayonida eski FIM jildi bir bayt ham o'zgarmagan bo'lishi shart.
        for rel_path, original_bytes in legacy_snapshot.items():
            assert (legacy_dir / rel_path).read_bytes() == original_bytes
    finally:
        reader.close()

    assert result.baseline_count == 1
    assert result.event_count == 2
    assert result.backup_count == 1

    target_db_path = target_dir / "fim.db"
    target_key_path = target_dir / _key_filename()
    target_guard_path = target_dir / "fim.db.event.guard"
    assert target_db_path.is_file()
    assert target_key_path.is_file()
    assert target_guard_path.is_file()

    guard = json.loads(target_guard_path.read_text(encoding="utf-8"))
    assert guard["database"] == str(target_db_path.resolve())

    migrated_db = Database(target_db_path, BaselineIntegrity(target_key_path))
    assert migrated_db.verify_baseline_integrity()
    assert migrated_db.verify_event_integrity()
    assert migrated_db.verify_baseline_root(watched)
    events = migrated_db.get_events(10)
    assert [event["event_type"] for event in events] == ["MODIFIED", "BASELINE_CREATED"]

    migrated_backups = BackupStore(target_dir / "backups")
    assert migrated_backups.has_snapshot(digest)

    # Eski FIM jildi o'chirilmagan va kalit/guard/zaxira fayllari ham saqlangan bo'lishi shart.
    for rel_path, original_bytes in legacy_snapshot.items():
        if rel_path.name != "fim.db":
            assert (legacy_dir / rel_path).read_bytes() == original_bytes
    assert Database(legacy_db_path, BaselineIntegrity(legacy_key_path)).count_events() == 2


def test_migrate_legacy_data_refuses_to_overwrite_existing_target(tmp_path: Path) -> None:
    legacy_dir, target_dir, _watched, _sample, _digest, _bytes = _seed_legacy_environment(tmp_path)
    target_dir.mkdir(parents=True)
    existing_db = target_dir / "fim.db"
    existing_db.write_bytes(b"keep-me-intact")

    with pytest.raises(FileExistsError):
        migrate_legacy_data(legacy_dir=legacy_dir, target_dir=target_dir)

    assert existing_db.read_bytes() == b"keep-me-intact"


def test_migrate_legacy_data_rolls_back_on_tampered_journal_or_corrupt_backup(tmp_path: Path) -> None:
    legacy_dir, target_dir, _watched, _sample, digest, _bytes = _seed_legacy_environment(tmp_path)

    # 1. Buzilgan zaxira .bin fayli rad etilishi kerak.
    backup_file = legacy_dir / "backups" / digest[:2] / f"{digest}.bin"
    original_backup = backup_file.read_bytes()
    backup_file.write_bytes(b"corrupted-backup")
    with pytest.raises(PermissionError):
        migrate_legacy_data(legacy_dir=legacy_dir, target_dir=target_dir)
    assert not (target_dir / "fim.db").exists()
    assert not (target_dir / _key_filename()).exists()
    backup_file.write_bytes(original_backup)

    # 2. Buzilgan nazorat jurnali rad etilishi kerak.
    with sqlite3.connect(legacy_dir / "fim.db") as conn:
        conn.execute("UPDATE events SET details='tampered' WHERE id=1")
    with pytest.raises(PermissionError):
        migrate_legacy_data(legacy_dir=legacy_dir, target_dir=target_dir)
    assert not (target_dir / "fim.db").exists()
    assert not (target_dir / _key_filename()).exists()
    assert (legacy_dir / "fim.db").is_file()


def test_prepare_startup_database_user_consent_flows(tmp_path: Path) -> None:
    legacy_dir, target_dir, watched, _sample, _digest, _bytes = _seed_legacy_environment(tmp_path)
    target_db = target_dir / "fim.db"

    # Bekor qilish (None): bo'sh baza yaratmaydi va eski jildni o'zgartirmaydi.
    cancelled = prepare_startup_database(
        target_db,
        legacy_dir=legacy_dir,
        target_dir=target_dir,
        consent_prompt=lambda _candidate: None,
    )
    assert cancelled is None
    assert not target_db.exists()
    assert (legacy_dir / "fim.db").is_file()

    # Tasdiqlash (True): xavfsiz migratsiya qiladi va eski yozuvlarni ochadi.
    info_calls = []
    migrated = prepare_startup_database(
        target_db,
        legacy_dir=legacy_dir,
        target_dir=target_dir,
        consent_prompt=lambda _candidate: True,
        on_info=info_calls.append,
    )
    assert migrated is not None
    assert len(info_calls) == 1
    assert info_calls[0].baseline_count == 1
    assert info_calls[0].event_count == 1
    assert migrated.verify_baseline_root(watched)
    assert migrated.count_events() == 1
    assert (legacy_dir / "fim.db").is_file()

    # Rad etish (False): yangi katalogda eski ma'lumotsiz bo'sh baza ochadi, eski jild saqlanadi.
    fresh_target = tmp_path / "IntegrexFresh"
    fresh_db_path = fresh_target / "fim.db"
    declined = prepare_startup_database(
        fresh_db_path,
        legacy_dir=legacy_dir,
        target_dir=fresh_target,
        consent_prompt=lambda _candidate: False,
    )
    assert declined is not None
    assert declined.count_baseline() == 0
    assert declined.count_events() == 0
    assert (legacy_dir / "fim.db").is_file()


def test_prepare_startup_database_aborts_without_blank_db_if_migration_fails(tmp_path: Path) -> None:
    legacy_dir, target_dir, _watched, _sample, _digest, _bytes = _seed_legacy_environment(tmp_path)
    target_db = target_dir / "fim.db"

    with sqlite3.connect(legacy_dir / "fim.db") as conn:
        conn.execute("UPDATE events SET path='tampered' WHERE id=1")

    errors = []
    result = prepare_startup_database(
        target_db,
        legacy_dir=legacy_dir,
        target_dir=target_dir,
        consent_prompt=lambda _candidate: True,
        on_error=lambda candidate, exc: errors.append((candidate, exc)),
    )
    assert result is None
    assert len(errors) == 1
    assert not target_db.exists()
    assert (legacy_dir / "fim.db").is_file()


def test_repeated_startup_after_migration_does_not_duplicate_or_reprompt(tmp_path: Path) -> None:
    legacy_dir, target_dir, watched, _sample, _digest, _bytes = _seed_legacy_environment(tmp_path)
    target_db = target_dir / "fim.db"

    migrated = prepare_startup_database(
        target_db,
        legacy_dir=legacy_dir,
        target_dir=target_dir,
        consent_prompt=lambda _candidate: True,
        on_info=lambda _result: None,
    )
    assert migrated is not None
    assert migrated.count_events() == 1

    # Ikkinchi ishga tushirishda nomzod chiqmasligi va mavjud baza saqlanishi kerak.
    assert detect_legacy_migration_candidate(legacy_dir=legacy_dir, target_dir=target_dir) is None
    prompt_called = {"count": 0}

    def fail_if_prompted(_candidate):
        prompt_called["count"] += 1
        return True

    reopened = prepare_startup_database(
        target_db,
        legacy_dir=legacy_dir,
        target_dir=target_dir,
        consent_prompt=fail_if_prompted,
    )
    assert reopened is not None
    assert prompt_called["count"] == 0
    assert reopened.count_baseline() == 1
    assert reopened.count_events() == 1
    assert reopened.verify_baseline_root(watched)


def test_migration_windows_process_and_mutex_checks_propagate_access_denied(monkeypatch) -> None:
    from fim_app.security import migration

    class FakeKernel32:
        class OpenProcess:
            argtypes = []
            restype = None
            def __new__(cls, *_args):
                return 0
        class GetExitCodeProcess:
            argtypes = []
            restype = None
        class CloseHandle:
            argtypes = []
            restype = None
        class CreateMutexW:
            argtypes = []
            restype = None
            def __new__(cls, *_args):
                return 0

    monkeypatch.setattr(migration, "os", type("FakeOS", (), {
        "name": "nt", "path": migration.os.path, "fspath": migration.os.fspath,
    })())
    monkeypatch.setattr(migration.ctypes, "WinDLL", lambda *_a, **_kw: FakeKernel32(), raising=False)
    monkeypatch.setattr(migration.ctypes, "set_last_error", lambda _v: None, raising=False)
    monkeypatch.setattr(migration.ctypes, "get_last_error", lambda: 5, raising=False)

    with pytest.raises(PermissionError):
        migration._pid_is_running(1234)
    with pytest.raises(PermissionError):
        migration._worker_mutex_is_active()

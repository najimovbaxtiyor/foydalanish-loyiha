from pathlib import Path
import hashlib
import hmac
import json
import sqlite3

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_hmac_detects_baseline_tampering(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    signature = tmp_path / "baseline.sig"
    records = [{"path": "C:/data/a.txt", "sha256": "a" * 64}]
    integrity.sign(records, signature)
    assert integrity.verify(records, signature)
    changed = [{"path": "C:/data/a.txt", "sha256": "b" * 64}]
    assert not integrity.verify(changed, signature)


def test_verify_does_not_create_missing_key(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "missing.key")
    signature = tmp_path / "baseline.sig"
    signature.write_text("0" * 64, encoding="ascii")
    assert not integrity.verify([], signature)
    assert not integrity.key_path.exists()


def test_database_rejects_tampered_baseline_rows(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.set_baseline("sample.txt", "a" * 64)
    assert database.verify_baseline_integrity()
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE baseline SET sha256=?", ("b" * 64,))
    assert not database.verify_baseline_integrity()
    try:
        database.get_baseline("sample.txt")
        assert False, "Untrusted baseline read must be blocked"
    except PermissionError:
        pass


def test_event_hmac_chain_detects_tampering(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("CREATED", "sample.txt", new_sha256="a" * 64)
    assert database.verify_event_integrity()
    assert database.get_events(1)[0]["integrity_status"] == "HMAC bilan tasdiqlangan"
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path=? WHERE id=?", ("changed.txt", event_id))
    assert not database.verify_event_integrity()
    try:
        database.get_events(10)
        assert False, "Tampered event history must be blocked"
    except PermissionError:
        pass


def test_event_chain_links_records_in_order(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    database.add_event("MODIFIED", "one.txt")
    assert database.verify_event_integrity()
    assert len(database.get_events(10)) == 2


def test_missing_key_does_not_re_sign_existing_database(tmp_path: Path) -> None:
    database_path = tmp_path / "existing.db"
    with sqlite3.connect(database_path) as connection:
        connection.execute("CREATE TABLE baseline (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, path TEXT NOT NULL, old_sha256 TEXT, new_sha256 TEXT, details TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    key_path = tmp_path / "missing.key"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    assert not database.verify_baseline_integrity()
    assert not key_path.exists()


def test_lost_key_blocks_baseline_updates_without_recreating_key(tmp_path: Path) -> None:
    key_path = tmp_path / "secret.key"
    database = Database(tmp_path / "fim.db", BaselineIntegrity(key_path))
    database.initialize()
    database.set_baseline("sample.txt", "a" * 64)
    key_path.unlink()
    assert not database.verify_baseline_integrity()
    try:
        database.set_baseline("sample.txt", "b" * 64)
        assert False, "Missing HMAC key must block baseline updates"
    except PermissionError:
        pass
    assert not key_path.exists()


def test_baseline_and_signature_rollback_together_on_signing_error(tmp_path: Path, monkeypatch) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    database = Database(tmp_path / "fim.db", integrity)
    database.initialize()
    database.set_baseline("old.txt", "a" * 64)
    old_records = database.get_all_baseline()

    def fail_signing(records, context=None):
        raise OSError("simulated signature write failure")

    monkeypatch.setattr(integrity, "sign_value", fail_signing)
    try:
        database.replace_baseline([{"path": "new.txt", "sha256": "b" * 64}])
        assert False, "Failed signing must abort the baseline transaction"
    except OSError:
        pass
    monkeypatch.undo()
    assert database.get_all_baseline() == old_records
    assert database.verify_baseline_integrity()


def test_baseline_is_bound_to_selected_root_and_root_tampering_is_detected(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root_a = tmp_path / "folder-a"
    root_a.mkdir()
    root_b = tmp_path / "folder-b"
    root_b.mkdir()
    database.replace_baseline([], root=root_a)
    assert database.verify_baseline_integrity()
    assert database.verify_baseline_root(root_a)
    assert not database.verify_baseline_root(root_b)
    with sqlite3.connect(tmp_path / "fim.db") as connection:
        connection.execute(
            "UPDATE security_metadata SET value=? WHERE key='baseline_root'",
            (str(root_b.resolve()),),
        )
    assert not database.verify_baseline_integrity()


def test_event_tail_truncation_is_detected_by_signed_anchor(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    database.add_event("MODIFIED", "one.txt")
    assert database.verify_event_integrity()
    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM events WHERE id=(SELECT MAX(id) FROM events)")
    assert not database.verify_event_integrity()


def test_new_event_is_blocked_when_existing_journal_is_tampered(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("CREATED", "original.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=?", (event_id,))
    try:
        database.add_event("CREATED", "next.txt")
        assert False, "New events must not be appended to an untrusted journal"
    except PermissionError:
        pass


def test_deleting_event_anchor_is_detected_after_reinitialization(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM security_metadata WHERE key='event_anchor'")
    database.initialize()
    assert not database.verify_event_integrity()


def test_baseline_size_and_mtime_are_hmac_protected(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{"path": str(tmp_path / "file.txt"), "sha256": "a" * 64, "size": 10, "mtime_ns": 123}],
        root=tmp_path,
    )
    assert database.verify_baseline_integrity()
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE baseline SET size=999")
    assert not database.verify_baseline_integrity()


def test_transitional_baseline_signature_remains_verifiable(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    integrity.ensure_key()
    records = [{
        "path": "sample.txt",
        "sha256": "a" * 64,
        "size": 7,
        "mtime_ns": 123,
        "updated_at": "2026-11-12 00:00:00",
    }]
    old_payload = {
        "records": json.loads(integrity._canonical(records)),
        "context": {},
    }
    key = integrity._load_existing_key()
    signature = hmac.new(
        key, integrity._canonical_payload(old_payload), hashlib.sha256
    ).hexdigest()
    assert integrity.verify_value(records, signature)



def test_deleting_both_database_anchor_rows_is_detected_by_guard_file(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    assert database._event_guard_path.is_file()
    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM security_metadata WHERE key IN ('event_anchor','event_anchor_initialized')")
    database.initialize()
    assert not database.verify_event_integrity()
    with sqlite3.connect(database_path) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM security_metadata WHERE key='event_anchor'"
        ).fetchone()[0] == 0



def test_baseline_rejects_paths_outside_signed_root(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root = tmp_path / "protected"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    database.replace_baseline([], root=root)
    try:
        database.set_baseline(str(outside), "a" * 64)
        assert False, "Paths outside the signed root must be rejected"
    except ValueError:
        pass
    try:
        database.replace_baseline(
            [{"path": str(outside), "sha256": "b" * 64}]
        )
        assert False, "Bulk baseline updates must reject paths outside the signed root"
    except ValueError:
        pass
    assert database.get_all_baseline() == []
    assert database.verify_baseline_integrity()


def test_baseline_rejects_root_directory_as_file(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root = tmp_path / "protected"
    root.mkdir()
    database.replace_baseline([], root=root)
    try:
        database.set_baseline(str(root), "a" * 64)
        assert False, "The monitored root itself cannot be a baseline file"
    except ValueError:
        pass

from pathlib import Path
import sqlite3
import pytest

from fim_app.core.hash_engine import calculate_sha256
from fim_app.core.scanner import scan_directory, scan_directory_detailed
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_sha256_matches_known_value(tmp_path: Path):
    file = tmp_path / "hello.txt"
    file.write_bytes(b"hello")
    assert calculate_sha256(file) == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_sha256_rejects_invalid_chunk_size(tmp_path: Path):
    file = tmp_path / "a"
    file.write_text("a")
    with pytest.raises(ValueError):
        calculate_sha256(file, 0)


def test_scan_directory_recursively(tmp_path: Path):
    nested = tmp_path / "nested"
    nested.mkdir()
    (tmp_path / "one.txt").write_text("one")
    (nested / "two.txt").write_text("two")
    result = scan_directory(tmp_path)
    assert len(result) == 2
    assert all(len(value) == 64 for value in result.values())


def test_scan_missing_directory_raises(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        scan_directory(tmp_path / "missing")


def test_database_baseline_and_events(tmp_path: Path):
    db = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "security.key"))
    db.initialize()
    digest = "a" * 64
    db.set_baseline("C:/test.txt", digest, 3, 123)
    assert db.get_baseline("C:/test.txt")["sha256"] == digest
    assert db.verify_baseline_integrity()
    event_id = db.add_event("MODIFIED", "C:/test.txt", digest, "b" * 64)
    assert event_id > 0
    assert db.get_events()[0]["new_sha256"] == "b" * 64


def test_hmac_detects_baseline_tampering(tmp_path: Path):
    signer = BaselineIntegrity(tmp_path / "security.key")
    signature = tmp_path / "baseline.sig"
    original = [{"path": "a.txt", "sha256": "a" * 64}]
    signer.sign(original, signature)
    assert signer.verify(original, signature)
    assert not signer.verify([{"path": "a.txt", "sha256": "b" * 64}], signature)


def test_database_refuses_to_resign_tampered_baseline(tmp_path: Path):
    db_path = tmp_path / "fim.db"
    db = Database(db_path, BaselineIntegrity(tmp_path / "security.key"))
    db.initialize()
    db.set_baseline("C:/test.txt", "a" * 64)
    with sqlite3.connect(db_path) as connection:
        connection.execute("UPDATE baseline SET sha256=?", ("b" * 64,))
    assert not db.verify_baseline_integrity()
    with pytest.raises(PermissionError):
        db.set_baseline("C:/another.txt", "c" * 64)



def test_count_baseline_verifies_signature_before_returning_count(tmp_path: Path):
    db_path = tmp_path / "fim.db"
    db = Database(db_path, BaselineIntegrity(tmp_path / "security.key"))
    db.initialize()
    db.set_baseline("C:/one.txt", "a" * 64)
    db.set_baseline("C:/two.txt", "b" * 64)
    assert db.count_baseline() == 2
    with sqlite3.connect(db_path) as connection:
        connection.execute("UPDATE baseline SET sha256=? WHERE path=?", ("c" * 64, "C:/two.txt"))
    with pytest.raises(PermissionError):
        db.count_baseline()

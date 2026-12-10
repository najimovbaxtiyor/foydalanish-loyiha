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


def test_identical_sha256_backup_restore_disambiguates_and_restores_only_selected_target(tmp_path: Path) -> None:
    from fim_app.core.backups import BackupStore, matching_baseline_paths

    watched = tmp_path / "watched"
    watched.mkdir()
    file_a = watched / "alpha.txt"
    file_b = watched / "sub" / "beta.txt"
    file_b.parent.mkdir(parents=True)
    shared_bytes = b"shared-baseline-content"
    file_a.write_bytes(shared_bytes)
    file_b.write_bytes(shared_bytes)
    digest = calculate_sha256(file_a)

    db = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "security.key"))
    db.initialize()
    db.replace_baseline(
        [
            {"path": str(file_a.resolve()), "sha256": digest, "size": len(shared_bytes), "mtime_ns": file_a.stat().st_mtime_ns},
            {"path": str(file_b.resolve()), "sha256": digest, "size": len(shared_bytes), "mtime_ns": file_b.stat().st_mtime_ns},
        ],
        root=watched,
    )
    backups = BackupStore(tmp_path / "backups")
    backups.store_file(file_a, digest)

    matches = matching_baseline_paths(db.get_all_baseline(), digest)
    assert matches == sorted([str(file_a.resolve()), str(file_b.resolve())])

    # Modify both files differently; restore only the second chosen file (file_b).
    file_a.write_bytes(b"modified-a")
    file_b.write_bytes(b"modified-b")
    backups.restore_file(matches[1], digest, watched)
    assert file_b.read_bytes() == shared_bytes
    assert file_a.read_bytes() == b"modified-a"

    # Tampered .bin backup must be rejected before restore.
    snap = backups._snapshot_path(digest)
    snap.write_bytes(b"corrupted")
    assert not backups.has_snapshot(digest)
    with pytest.raises(OSError):
        backups.restore_file(matches[0], digest, watched)


def test_sqlite_wal_mode_and_concurrent_event_writes_preserve_hmac_chain(tmp_path: Path) -> None:
    import concurrent.futures

    db_path = tmp_path / "fim.db"
    db = Database(db_path, BaselineIntegrity(tmp_path / "security.key"))
    db.initialize()
    with sqlite3.connect(db_path) as connection:
        mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"

    def write_batch(worker_idx: int) -> None:
        worker_db = Database(db_path, BaselineIntegrity(tmp_path / "security.key"))
        for i in range(10):
            worker_db.add_event("CREATED", f"file-{worker_idx}-{i}.txt", new_sha256=f"{worker_idx:02x}" * 32)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(write_batch, idx) for idx in range(4)]
        for fut in futures:
            fut.result()

    assert db.count_events() == 40
    assert db.verify_event_integrity()

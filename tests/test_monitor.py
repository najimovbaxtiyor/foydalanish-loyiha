from pathlib import Path
import hashlib
import sqlite3
import threading

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database
from fim_app.core.monitor import FileMonitor


def test_delete_event_does_not_erase_trusted_baseline(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    target = tmp_path / "important.txt"
    target.write_text("original", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    database.set_baseline(str(target.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._deleted(str(target))
    assert database.get_baseline(str(target.resolve())) is not None
    assert database.verify_baseline_integrity()
    assert database.get_events(1)[0]["event_type"] == "DELETED"


def test_move_event_preserves_source_baseline(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    source = tmp_path / "source.txt"
    destination = tmp_path / "destination.txt"
    source.write_text("content", encoding="utf-8")
    destination.write_text("content", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    database.set_baseline(str(source.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._moved(str(source), str(destination))
    assert database.get_baseline(str(source.resolve())) is not None
    assert database.verify_baseline_integrity()
    assert database.get_events(1)[0]["event_type"] == "MOVED"
    monitor.stop()


def test_monitor_refuses_untrusted_baseline(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.set_baseline("trusted.txt", "a" * 64)
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE baseline SET sha256=?", ("b" * 64,))
    monitor = FileMonitor(tmp_path, database)
    with pytest.raises(PermissionError):
        monitor.start()


def test_monitor_requires_same_root_as_signed_baseline(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    other = tmp_path / "other"
    watched.mkdir()
    other.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    wrong_monitor = FileMonitor(other, database)
    with pytest.raises(PermissionError, match="boşqa jild"):
        wrong_monitor.start()
    right_monitor = FileMonitor(watched, database)
    right_monitor.start()
    right_monitor.stop()


def test_directory_deletion_records_all_baseline_descendants(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    nested = watched / "nested"
    nested.mkdir(parents=True)
    file_a = nested / "a.txt"
    file_b = nested / "b.txt"
    file_a.write_text("a", encoding="utf-8")
    file_b.write_text("b", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    rows = [
        {"path": str(p.resolve()), "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
         "size": p.stat().st_size, "mtime_ns": p.stat().st_mtime_ns}
        for p in (file_a, file_b)
    ]
    database.replace_baseline(rows, root=watched)
    monitor = FileMonitor(watched, database)
    monitor._deleted_directory(str(nested))
    events = database.get_events(10)
    deleted_paths = {e["path"] for e in events if e["event_type"] == "DELETED"}
    assert deleted_paths == {str(file_a.resolve()), str(file_b.resolve())}
    assert database.verify_baseline_integrity()


def test_directory_move_records_moved_baseline_descendants(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    source_dir = watched / "old"
    source_dir.mkdir(parents=True)
    source_file = source_dir / "report.txt"
    source_file.write_text("report", encoding="utf-8")
    destination_dir = watched / "new"
    destination_dir.mkdir()
    destination_file = destination_dir / "report.txt"
    destination_file.write_text("report", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{"path": str(source_file.resolve()),
          "sha256": hashlib.sha256(source_file.read_bytes()).hexdigest(),
          "size": source_file.stat().st_size, "mtime_ns": source_file.stat().st_mtime_ns}],
        root=watched,
    )
    monitor = FileMonitor(watched, database)
    monitor._moved_directory(str(source_dir), str(destination_dir))
    events = database.get_events(10)
    assert any(e["event_type"] == "MOVED" and e["path"] == str(source_file.resolve()) for e in events)
    assert database.get_baseline(str(source_file.resolve())) is not None


def test_duplicate_delete_events_are_recorded_once_within_dedupe_window(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    target = tmp_path / "important.txt"
    target.write_text("original", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    database.set_baseline(str(target.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._deleted(str(target))
    monitor._deleted(str(target))
    events = database.get_events(10)
    assert len([event for event in events if event["event_type"] == "DELETED"]) == 1


def test_duplicate_directory_child_move_is_recorded_once(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    source = tmp_path / "old.txt"
    destination = tmp_path / "new.txt"
    source.write_text("same content", encoding="utf-8")
    destination.write_text("same content", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    database.set_baseline(str(source.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._moved(str(source), str(destination))
    monitor._moved(str(source), str(destination))
    events = database.get_events(10)
    assert len([event for event in events if event["event_type"] == "MOVED"]) == 1


def test_pending_event_queue_is_bounded_and_reports_overflow(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    monitor = FileMonitor(tmp_path, database)
    monitor._max_pending_events = 1
    monitor._queue("CREATED", str(tmp_path / "first.txt"), delay=60)
    monitor._queue("CREATED", str(tmp_path / "second.txt"), delay=60)
    assert len(monitor._timers) == 1
    events = database.get_events(10)
    assert any(
        event["event_type"] == "ERROR" and "navbati" in (event["details"] or "")
        for event in events
    )
    monitor.stop()


def test_stop_cancels_startup_reconciliation(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor.start()
    monitor.stop()
    assert monitor._reconcile_cancel.is_set()
    assert monitor._closed


def test_overflow_recovery_waits_for_pending_queue_to_drain(tmp_path: Path, monkeypatch) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    monitor = FileMonitor(tmp_path, database)
    monitor._max_pending_events = 1
    called = threading.Event()
    def fake_reconcile():
        called.set()

    monkeypatch.setattr(monitor, "_reconcile_startup_state", fake_reconcile)
    monitor._queue("CREATED", str(tmp_path / "first.txt"), delay=0.1)
    monitor._queue("CREATED", str(tmp_path / "second.txt"), delay=0.1)
    assert called.wait(3)
    monitor.stop()


def test_monitor_does_not_follow_symlink_outside_root(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    outside = tmp_path / "outside"
    watched.mkdir()
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("private", encoding="utf-8")
    link = watched / "linked.txt"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor._queue("CREATED", str(link), delay=0.1)
    assert str(link) not in monitor._timers
    assert monitor._path_is_within_root(link)
    assert not monitor._path_is_within_root(secret)
    monitor.stop()


def test_monitor_rejects_event_path_outside_root(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    outside = tmp_path / "outside.txt"
    watched.mkdir()
    outside.write_text("outside", encoding="utf-8")
    monitor = FileMonitor(watched)
    monitor._queue("CREATED", str(outside), delay=60)
    assert not monitor._timers
    monitor.stop()


def test_monitor_identifies_reparse_point_before_hashing(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "linked.txt"
    external = tmp_path / "external.txt"
    external.write_text("external", encoding="utf-8")
    try:
        target.symlink_to(external)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    monitor = FileMonitor(watched)
    assert monitor._is_reparse_or_symlink(target)
    monitor.stop()


def test_delete_outside_root_is_ignored(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor._deleted(str(outside))
    assert database.get_events(10) == []
    monitor.stop()


def test_process_logs_security_event_for_symlink_without_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    external = tmp_path / "external.txt"
    external.write_text("secret", encoding="utf-8")
    link = watched / "link.txt"
    try:
        link.symlink_to(external)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def forbidden_hash(_path):
        raise AssertionError("Symlink target must never be hashed")

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", forbidden_hash)
    monitor._process("CREATED", str(link))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    monitor.stop()


def test_monitor_rejects_file_inside_symlinked_parent_without_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    outside = tmp_path / "outside"
    watched.mkdir()
    outside.mkdir()
    external_file = outside / "secret.txt"
    external_file.write_text("private", encoding="utf-8")
    linked_directory = watched / "linked-directory"
    try:
        linked_directory.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Directory symlinks are not available on this platform")
    target = linked_directory / "secret.txt"
    missing_target = linked_directory / "not-created-yet.txt"
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def forbidden_hash(_path):
        raise AssertionError("A file under a symlinked parent must never be hashed")

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", forbidden_hash)
    assert monitor._path_has_reparse_component(target)
    assert monitor._path_has_reparse_component(missing_target)
    monitor._process("CREATED", str(target))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    monitor.stop()


def test_pending_timer_capacity_is_bounded_to_prevent_thread_exhaustion(tmp_path: Path) -> None:
    monitor = FileMonitor(tmp_path)
    assert 1 <= monitor._max_pending_events <= 256
    monitor.stop()


def test_monitor_rechecks_reparse_path_after_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "changing.txt"
    target.write_text("safe", encoding="utf-8")
    external = tmp_path / "external.txt"
    external.write_text("outside", encoding="utf-8")
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def swap_to_symlink(_path):
        target.unlink()
        try:
            target.symlink_to(external)
        except (OSError, NotImplementedError):
            pytest.skip("File symlinks are not available on this platform")
        return "a" * 64

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", swap_to_symlink)
    monitor._process("CREATED", str(target))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    assert not any(item["event_type"] == "CREATED" for item in recorded)
    monitor.stop()


def test_moved_file_rechecks_reparse_path_after_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    source = watched / "source.txt"
    destination = watched / "destination.txt"
    external = tmp_path / "external.txt"
    source.write_text("source", encoding="utf-8")
    destination.write_text("destination", encoding="utf-8")
    external.write_text("external secret", encoding="utf-8")
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def swap_to_symlink(_path):
        destination.unlink()
        try:
            destination.symlink_to(external)
        except (OSError, NotImplementedError):
            pytest.skip("File symlinks are not available on this platform")
        return hashlib.sha256(b"destination").hexdigest()

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", swap_to_symlink)
    monitor._moved(str(source), str(destination))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    assert not any(item["event_type"] == "MOVED" for item in recorded)
    monitor.stop()


def test_monitor_audit_records_observer_context(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    monitor = FileMonitor(tmp_path, database)
    monitor._record("CREATED", str(tmp_path / "new.txt"), "a" * 64)
    event = database.get_events(1)[0]
    details = event["details"] or ""
    assert "Kuzatuv muhiti:" in details
    assert "foydalanuvchi=" in details
    assert "kompyuter=" in details
    assert "PID=" in details


def test_monitor_refuses_untrusted_event_journal_on_startup(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", "original.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")
    monitor = FileMonitor(watched, database)
    with pytest.raises(PermissionError, match="Nazorat jurnali"):
        monitor.start()


def test_monitor_stops_and_reports_when_journal_is_tampered_at_runtime(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    event_id = database.add_event("CREATED", "original.txt")
    reported = []
    monitor = FileMonitor(watched, database, callback=reported.append)
    monitor.start()
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=?", (event_id,))
    monitor._record("CREATED", str(watched / "new.txt"), "a" * 64)
    assert monitor._closed
    assert monitor._process_cancel.is_set()
    assert monitor._reconcile_cancel.is_set()
    assert reported
    assert reported[-1]["event_type"] == "JOURNAL_INTEGRITY_ERROR"
    monitor.stop()


def test_monitor_event_deduplication_cache_has_a_hard_limit(tmp_path: Path) -> None:
    monitor = FileMonitor(tmp_path)
    for index in range(2500):
        monitor._record("DELETED", str(tmp_path / f"removed-{index}.txt"), None)
    assert len(monitor._recent_events) <= 2048
    monitor.stop()


def test_move_from_outside_into_monitored_root_queues_created_event(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    outside = tmp_path / "outside.txt"
    watched.mkdir()
    outside.write_text("external", encoding="utf-8")
    inside_dest = watched / "imported.txt"
    inside_dest.write_text("external", encoding="utf-8")

    monitor = FileMonitor(watched)
    queued = []
    monkeypatch.setattr(monitor, "_queue", lambda event_type, path, delay=None: queued.append((event_type, path)))
    monitor._moved(str(outside), str(inside_dest))
    assert queued == [("CREATED", str(inside_dest.resolve()))]
    monitor.stop()


def test_monitor_processes_large_file_creation_and_modification(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "large_payload.bin"
    payload_v1 = b"A" * (2 * 1024 * 1024 + 123)
    target.write_bytes(payload_v1)

    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)

    recorded = []
    monitor = FileMonitor(watched, database, callback=recorded.append)
    monitor._process("CREATED", str(target))
    events = database.get_events(5)
    assert events[0]["event_type"] == "CREATED"
    assert events[0]["new_sha256"] == hashlib.sha256(payload_v1).hexdigest()

    payload_v2 = b"B" * (2 * 1024 * 1024 + 456)
    target.write_bytes(payload_v2)
    monitor._process("MODIFIED", str(target))
    events_after = database.get_events(5)
    assert events_after[0]["event_type"] == "MODIFIED"
    assert events_after[0]["old_sha256"] == hashlib.sha256(payload_v1).hexdigest()
    assert events_after[0]["new_sha256"] == hashlib.sha256(payload_v2).hexdigest()
    monitor.stop()


def test_monitor_stop_and_restart_resets_overflow_state_cleanly(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)

    monitor = FileMonitor(watched, database)
    monitor._overflow_reported = True
    monitor._retry_counts["x"] = 2
    monitor.start()
    assert not monitor._closed
    assert not monitor._overflow_reported
    assert monitor._retry_counts == {}
    monitor.stop()
    assert monitor._closed
    # Restart after stop must recreate executor cleanly
    monitor.start()
    assert not monitor._closed
    monitor.stop()

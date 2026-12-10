"""Alohida fayl, bir nechta fayl va jild bo‘yicha etalon, monitoring hamda tiklash testlari."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import nullcontext
from pathlib import Path

import pytest

from fim_app import background
from fim_app.core import scanner
from fim_app.core.backups import BackupStore
from fim_app.core.monitor import FileMonitor
from fim_app.security.baseline import BaselineIntegrity
from fim_app.security.scheduler import install_logon_task
from fim_app.security.windows import check_targets_access
from fim_app.storage.database import Database


def _file_record(path: Path) -> dict[str, object]:
    stat = path.stat()
    return {
        "path": str(path.resolve()),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
    }


def _make_db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "hmac.key"))
    db.initialize()
    return db


def test_single_and_multi_file_baseline_scope_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "fim.db"
    db = _make_db(tmp_path)

    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    single = dir_a / "single.txt"
    single.write_text("alpha", encoding="utf-8")
    second = dir_b / "second.txt"
    second.write_text("beta", encoding="utf-8")

    # 1. Bitta fayl uchun etalon
    hashes_one, errs_one = scanner.scan_files_detailed([single])
    assert not errs_one
    assert list(hashes_one.keys()) == [str(single.resolve())]

    db.replace_baseline([_file_record(single)], targets=[single])
    assert db.verify_baseline_integrity()
    assert db.verify_baseline_targets([single])
    assert not db.verify_baseline_targets([single, second])
    assert not db.verify_baseline_root(dir_a)
    scope_type, scope_val = db.get_baseline_scope()
    assert scope_type == "files"
    assert scope_val == [str(single.resolve())]

    # 2. Bir nechta fayl (turli papkalardan) uchun etalon
    hashes_many, errs_many = scanner.scan_files_detailed([single, second])
    assert not errs_many
    assert len(hashes_many) == 2

    db.replace_baseline([_file_record(single), _file_record(second)], targets=[single, second])
    assert db.verify_baseline_integrity()
    assert db.verify_baseline_targets([second, single])
    scope_type2, scope_val2 = db.get_baseline_scope()
    assert scope_type2 == "files"
    assert sorted(scope_val2) == sorted([str(single.resolve()), str(second.resolve())])

    # Etalondan tashqari faylni qo‘shish taqiqlanadi
    outsider = dir_b / "outsider.txt"
    outsider.write_text("outside", encoding="utf-8")
    with pytest.raises(ValueError, match="tanlangan fayllar"):
        db.set_baseline(str(outsider), "a" * 64)

    # baseline_targets buzilsa imzo rad etadi
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE security_metadata SET value=? WHERE key='baseline_targets'",
            (json.dumps([str(outsider.resolve())]),),
        )
    assert not db.verify_baseline_integrity()
    with pytest.raises(PermissionError):
        db.get_baseline_scope()

    # 3. Yangi bazada jild rejimiga o‘tish targets kalitini tozalashi kerak
    db2 = Database(tmp_path / "fim2.db", BaselineIntegrity(tmp_path / "hmac2.key"))
    db2.initialize()
    db2.replace_baseline([_file_record(single)], targets=[single])
    db2.replace_baseline([_file_record(single)], root=dir_a)
    assert db2.verify_baseline_root(dir_a)
    assert not db2.verify_baseline_targets([single])
    assert db2.get_baseline_scope()[0] == "folder"


def test_verify_integrity_reports_all_five_statuses_and_records_events(
    tmp_path: Path, monkeypatch
) -> None:
    db = _make_db(tmp_path)
    watched = tmp_path / "watched"
    watched.mkdir()

    intact_file = watched / "intact.txt"
    modified_file = watched / "modified.txt"
    deleted_file = watched / "deleted.txt"
    unreadable_file = watched / "unreadable.txt"
    for f, text in (
        (intact_file, "same"),
        (modified_file, "before"),
        (deleted_file, "gone"),
        (unreadable_file, "locked"),
    ):
        f.write_text(text, encoding="utf-8")

    records = [_file_record(f) for f in (intact_file, modified_file, deleted_file, unreadable_file)]
    db.replace_baseline(records, root=watched)

    # Diskdagi o‘zgarishlar: 1 o‘zgargan, 1 o‘chirilgan, 1 yangi, 1 o‘qib bo‘lmadi
    modified_file.write_text("after", encoding="utf-8")
    deleted_file.unlink()
    new_file = watched / "created.txt"
    new_file.write_text("brand-new", encoding="utf-8")

    real_calc = scanner.calculate_sha256

    def fake_calc(path, *args, **kwargs):
        if Path(path).name == "unreadable.txt":
            raise PermissionError("Test: faylni o‘qishga ruxsat yo‘q")
        return real_calc(path, *args, **kwargs)

    monkeypatch.setattr(scanner, "calculate_sha256", fake_calc)

    findings = scanner.verify_integrity_against_baseline(db)
    by_name = {item.name: item for item in findings}

    assert by_name["intact.txt"].status == scanner.STATUS_INTACT
    assert by_name["modified.txt"].status == scanner.STATUS_MODIFIED
    assert by_name["deleted.txt"].status == scanner.STATUS_DELETED
    assert by_name["created.txt"].status == scanner.STATUS_NEW
    assert by_name["unreadable.txt"].status == scanner.STATUS_UNREADABLE

    written = scanner.record_comparison_events(db, findings, details_prefix="Test solishtirish")
    assert written == 4  # Yaxlit fayl hodisa yozmaydi
    events = db.get_events(20)
    by_event_path = {Path(e["path"]).name: e["event_type"] for e in events}
    assert by_event_path == {
        "modified.txt": "MODIFIED",
        "deleted.txt": "DELETED",
        "created.txt": "CREATED",
        "unreadable.txt": "ERROR",
    }


def test_verify_integrity_in_selected_files_mode_detects_all_file_states(
    tmp_path: Path, monkeypatch
) -> None:
    db = _make_db(tmp_path)
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()

    ok_file = dir_a / "ok.txt"
    chg_file = dir_a / "chg.txt"
    del_file = dir_b / "del.txt"
    err_file = dir_b / "err.txt"
    sibling_ignored = dir_a / "sibling_ignored.txt"

    for f, text in ((ok_file, "ok"), (chg_file, "v1"), (del_file, "bye"), (err_file, "err"), (sibling_ignored, "ignore")):
        f.write_text(text, encoding="utf-8")

    targets = [ok_file, chg_file, del_file, err_file]
    db.replace_baseline([_file_record(f) for f in targets], targets=targets)

    chg_file.write_text("v2", encoding="utf-8")
    del_file.unlink()
    sibling_new = dir_a / "new_sibling_outside_targets.txt"
    sibling_new.write_text("should not be tracked", encoding="utf-8")

    real_lstat = Path.lstat

    def fake_lstat(self: Path):
        if self.name == "err.txt":
            raise PermissionError("Test: lstat access denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", fake_lstat)

    findings = scanner.verify_integrity_against_baseline(db)
    by_name = {item.name: item for item in findings}
    assert set(by_name.keys()) == {"ok.txt", "chg.txt", "del.txt", "err.txt"}
    assert by_name["ok.txt"].status == scanner.STATUS_INTACT
    assert by_name["chg.txt"].status == scanner.STATUS_MODIFIED
    assert by_name["del.txt"].status == scanner.STATUS_DELETED
    assert by_name["err.txt"].status == scanner.STATUS_UNREADABLE


def test_monitor_target_files_watches_only_selected_files_and_reconciles(
    tmp_path: Path, monkeypatch
) -> None:
    db = _make_db(tmp_path)
    folder_a = tmp_path / "folder_a"
    folder_b = tmp_path / "folder_b"
    folder_a.mkdir()
    folder_b.mkdir()

    target1 = folder_a / "doc1.txt"
    target2 = folder_b / "doc2.txt"
    sibling = folder_a / "unrelated.txt"
    target1.write_text("doc1-v1", encoding="utf-8")
    target2.write_text("doc2-v1", encoding="utf-8")
    sibling.write_text("unrelated", encoding="utf-8")

    db.replace_baseline([_file_record(target1), _file_record(target2)], targets=[target1, target2])

    recorded: list[dict] = []
    monitor = FileMonitor(None, db, callback=recorded.append, target_files=[target1, target2])
    monitor.start()
    try:
        # Tanlangan fayllar qamrovda, qo‘shni fayl esa qamrovdan tashqarida
        assert monitor._path_is_within_root(target1)
        assert monitor._path_is_within_root(target2)
        assert not monitor._path_is_within_root(sibling)

        # Qo‘shni fayl hodisalari e’tiborsiz qoldiriladi
        monitor._queue("CREATED", str(sibling), delay=0.1)
        monitor._deleted(str(sibling))
        assert str(sibling) not in monitor._timers
        assert db.get_events(20) == []

        # Tanlangan fayl o‘zgarganda MODIFIED qayd etiladi
        target1.write_text("doc1-v2", encoding="utf-8")
        monitor._process("MODIFIED", str(target1))
        events = db.get_events(10)
        assert events[0]["event_type"] == "MODIFIED"
        assert Path(events[0]["path"]).resolve() == target1.resolve()

        # Tanlangan fayl ustiga tashqaridan fayl ko‘chirilsa ham MODIFIED qayd etiladi
        outside_src = tmp_path / "incoming.txt"
        outside_src.write_text("replaced-by-move", encoding="utf-8")
        target2.write_text("replaced-by-move", encoding="utf-8")
        queued: list[tuple[str, str]] = []
        monkeypatch.setattr(monitor, "_queue", lambda et, p, delay=None: queued.append((et, p)))
        monitor._moved(str(outside_src), str(target2))
        assert queued == [("CREATED", str(target2.resolve()))]

        # Tanlangan fayl o‘chirilsa DELETED qayd etiladi, lekin baseline saqlanadi
        target2.unlink()
        monitor._deleted(str(target2))
        assert any(e["event_type"] == "DELETED" and Path(e["path"]).resolve() == target2.resolve() for e in db.get_events(10))
        assert db.get_baseline(str(target2.resolve())) is not None
    finally:
        monitor.stop()

    # Boshlashdan oldingi o‘chirish va o‘zgartirishni reconciliation topishi
    target1.write_text("doc1-v3", encoding="utf-8")
    monitor2 = FileMonitor(None, db, callback=recorded.append, target_files=[target1, target2])
    monkeypatch.setattr(monitor2, "_queue", lambda et, p, delay=None: recorded.append({"queued": et, "path": p}))
    monitor2._reconcile_startup_state()
    events_after = db.get_events(20)
    assert any(e["event_type"] == "DELETED" and Path(e["path"]).resolve() == target2.resolve() for e in events_after)
    assert any(item.get("queued") == "MODIFIED" and Path(item["path"]).resolve() == target1.resolve() for item in recorded)
    monitor2.stop()


def test_backup_restore_supports_selected_files_scope_and_blocks_outside_paths(tmp_path: Path) -> None:
    store = BackupStore(tmp_path / "backups")
    folder = tmp_path / "docs"
    folder.mkdir()
    allowed_file = folder / "report.txt"
    other_file = folder / "other.txt"
    allowed_file.write_bytes(b"trusted-original-bytes")
    other_file.write_bytes(b"other-bytes")
    digest = hashlib.sha256(b"trusted-original-bytes").hexdigest()
    store.store_file(allowed_file, digest)

    # Buzilgan va o‘chirilgan tanlangan faylni tiklash
    allowed_file.write_bytes(b"tampered")
    restored = store.restore_file(allowed_file, digest, allowed_targets=[allowed_file])
    assert restored == allowed_file.resolve()
    assert allowed_file.read_bytes() == b"trusted-original-bytes"

    allowed_file.unlink()
    store.restore_file(allowed_file, digest, allowed_targets=[allowed_file])
    assert allowed_file.read_bytes() == b"trusted-original-bytes"

    # Ruxsat etilmagan faylga tiklash rad etiladi
    with pytest.raises(ValueError, match="tanlangan etalon fayllari"):
        store.restore_file(other_file, digest, allowed_targets=[allowed_file])

    # Buzilgan .bin zaxira nusxasi bilan tiklash rad etiladi
    snapshot = store._snapshot_path(digest)
    snapshot.write_bytes(b"corrupted-snapshot")
    with pytest.raises(OSError, match="SHA-256"):
        store.restore_file(allowed_file, digest, allowed_targets=[allowed_file])


def test_check_targets_access_and_background_scheduler_files_scope(tmp_path: Path, monkeypatch) -> None:
    file1 = tmp_path / "one.txt"
    file1.write_text("one", encoding="utf-8")
    sub = tmp_path / "subdir"
    sub.mkdir()

    ok, err = check_targets_access([file1])
    assert ok is True and err is None

    ok_dir, err_dir = check_targets_access([sub])
    assert ok_dir is False and err_dir

    ok_missing, err_missing = check_targets_access([tmp_path / "missing.txt"])
    assert ok_missing is False and err_missing

    # Background worker files-scope tekshiruvi
    db = _make_db(tmp_path)
    db.replace_baseline([_file_record(file1)], targets=[file1])
    monkeypatch.setattr(background, "APP_DATA_DIR", tmp_path)
    monkeypatch.setattr(background, "DATABASE_PATH", db.database_path)
    monkeypatch.setattr(background, "PID_FILE", tmp_path / "worker.pid")
    monkeypatch.setattr(background, "STOP_FILE", tmp_path / "worker.stop")
    monkeypatch.setattr(background, "WORKER_LOG", tmp_path / "worker.log")
    monkeypatch.setattr(background, "_worker_control_lock", lambda: nullcontext())
    monkeypatch.setattr(background, "_restrict_acl", lambda _p: None)
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: False)
    monkeypatch.setattr(background.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(background.subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200, raising=False)
    monkeypatch.setattr(background, "os", type("FakeOS", (), {
        "name": "nt",
        "path": background.os.path,
        "fspath": background.os.fspath,
        "getpid": background.os.getpid,
        "environ": background.os.environ,
    })())

    # Database(DATABASE_PATH) Integrity key path DB bilan bir papkada bo‘lishi uchun
    class PatchedDB(Database):
        def __init__(self, path):
            super().__init__(path, BaselineIntegrity(tmp_path / "hmac.key"))

    monkeypatch.setattr(background, "Database", PatchedDB)

    class FakeProc:
        pid = 991
        returncode = None
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
        def poll(self):
            return None

    started = {}
    real_popen = background.subprocess.Popen

    def selective_popen(cmd, **kw):
        # Muhim: faqat fon worker ishga tushirish buyrug'ini ushlaymiz;
        # Windows'da Database._secure_storage_acl() chaqiradigan `icacls` subprocess.run() buzilmasin.
        if isinstance(cmd, (list, tuple)) and "--fon-kuzatuvi" in cmd:
            started["cmd"] = list(cmd)
            return FakeProc()
        return real_popen(cmd, **kw)

    monkeypatch.setattr(background.subprocess, "Popen", selective_popen)
    ok_bg, msg_bg = background.start_background_worker(background.FILES_SCOPE_SENTINEL)
    assert ok_bg is True, msg_bg
    assert background.FILES_SCOPE_SENTINEL in started["cmd"]

    # Erta xatolik bilan tugagan worker worker.log sababini qaytarishi kerak
    (tmp_path / "worker.log").write_text(
        "2026-01-01 00:00:00 | ERROR | Fon jarayonida xatolik yuz berdi: Test aniq sabab\n",
        encoding="utf-8",
    )

    class FailingProc(FakeProc):
        returncode = 1
        def poll(self):
            return 1

    monkeypatch.setattr(
        background.subprocess,
        "Popen",
        lambda cmd, **kw: FailingProc() if isinstance(cmd, (list, tuple)) and "--fon-kuzatuvi" in cmd else real_popen(cmd, **kw),
    )
    ok_fail, msg_fail = background.start_background_worker(background.FILES_SCOPE_SENTINEL)
    assert ok_fail is False
    assert "Test aniq sabab" in msg_fail

    # HMAC buzilganda start_background_worker rad etishi kerak
    with sqlite3.connect(db.database_path) as conn:
        conn.execute(
            "UPDATE security_metadata SET value=? WHERE key='baseline_hmac'",
            ("0" * 64,),
        )
    ok_tamper, msg_tamper = background.start_background_worker(background.FILES_SCOPE_SENTINEL)
    assert ok_tamper is False
    assert "HMAC" in msg_tamper

    # Scheduler sentinel manzilni qabul qilishi (Windows bo‘lmagan muhitda xavfsiz qaytadi)
    ok_sched, _msg_sched = install_logon_task(background.FILES_SCOPE_SENTINEL)
    if os.name != "nt":
        assert ok_sched is False


def test_run_background_worker_files_scope_and_mismatch_or_tamper_rejection(
    tmp_path: Path, monkeypatch
) -> None:
    import logging

    folder = tmp_path / "docs"
    folder.mkdir()
    target = folder / "report.txt"
    target.write_text("clean", encoding="utf-8")

    db = _make_db(tmp_path)
    db.replace_baseline([_file_record(target)], targets=[target])

    monkeypatch.setattr(background, "APP_DATA_DIR", tmp_path)
    monkeypatch.setattr(background, "DATABASE_PATH", db.database_path)
    monkeypatch.setattr(background, "PID_FILE", tmp_path / "worker.pid")
    monkeypatch.setattr(background, "STOP_FILE", tmp_path / "worker.stop")
    log_path = tmp_path / "worker.log"
    monkeypatch.setattr(background, "WORKER_LOG", log_path)
    monkeypatch.setattr(background, "_restrict_acl", lambda _p: None)
    monkeypatch.setattr(background, "_acquire_worker_mutex", lambda: True)
    monkeypatch.setattr(background, "_release_worker_mutex", lambda: None)

    class PatchedDB(Database):
        def __init__(self, path):
            super().__init__(path, BaselineIntegrity(tmp_path / "hmac.key"))

    monkeypatch.setattr(background, "Database", PatchedDB)

    # Logger handlerlari boshqa testlardan qolib ketmasligi uchun tozalaymiz
    worker_logger = logging.getLogger("fim.worker")
    for h in list(worker_logger.handlers):
        worker_logger.removeHandler(h)
        h.close()

    started_monitors: list[FileMonitor] = []

    class FakeObserver:
        def is_alive(self) -> bool:
            return True

    def fake_start(self: FileMonitor) -> None:
        started_monitors.append(self)
        self._observer = FakeObserver()
        background.STOP_FILE.write_text("stop", encoding="ascii")

    def fake_stop(self: FileMonitor) -> None:
        self._observer = None

    monkeypatch.setattr(FileMonitor, "start", fake_start)
    monkeypatch.setattr(FileMonitor, "stop", fake_stop)

    # 1. To‘g‘ri @tanlangan-fayllar sentinel bilan ishga tushib xavfsiz to‘xtaydi
    rc_ok = background.run_background_worker(background.FILES_SCOPE_SENTINEL)
    assert rc_ok == 0
    assert len(started_monitors) == 1
    assert started_monitors[0].target_files == (target.resolve(),)
    ev_types = [e["event_type"] for e in db.get_events(20)]
    assert "BACKGROUND_STARTED" in ev_types
    assert "BACKGROUND_STOPPED" in ev_types

    # 2. Bazada files scope turganda eski jild argumenti rad etilishi kerak
    rc_mismatch = background.run_background_worker(folder)
    assert rc_mismatch == 1
    assert any(
        e["event_type"] == "ERROR" and "tanlangan fayllar rejimida" in (e.get("details") or "")
        for e in db.get_events(20)
    )

    # 3. HMAC buzilganda run_background_worker rad etadi va exit code 1 qaytaradi
    with sqlite3.connect(db.database_path) as conn:
        conn.execute(
            "UPDATE security_metadata SET value=? WHERE key='baseline_hmac'",
            ("f" * 64,),
        )
    rc_tamper = background.run_background_worker(background.FILES_SCOPE_SENTINEL)
    assert rc_tamper == 1
    assert "HMAC" in (background.last_worker_error_line() or "")


def test_verify_integrity_and_monitor_record_symlink_security_errors_preserving_baseline(
    tmp_path: Path, monkeypatch
) -> None:
    db = _make_db(tmp_path)
    watched = tmp_path / "watched"
    outside = tmp_path / "outside"
    watched.mkdir()
    outside.mkdir()

    safe_file = watched / "safe.txt"
    safe_file.write_text("safe", encoding="utf-8")
    outside_secret = outside / "secret.txt"
    outside_secret.write_text("secret", encoding="utf-8")

    db.replace_baseline([_file_record(safe_file)], root=watched)
    initial_hashes = {r["path"]: r["sha256"] for r in db.get_all_baseline()}

    dir_link = watched / "linked_dir"
    try:
        dir_link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Directory symlinks are not available on this platform")

    findings = scanner.verify_integrity_against_baseline(db)
    link_findings = [item for item in findings if item.path == str(dir_link)]
    assert len(link_findings) == 1
    assert link_findings[0].status == scanner.STATUS_UNREADABLE
    assert link_findings[0].is_security_error is True

    scanner.record_comparison_events(db, findings)
    assert any(
        e["event_type"] == "SECURITY_ERROR" and e["path"] == str(dir_link)
        for e in db.get_events(20)
    )

    # Monitor startup reconciliation ham SECURITY_ERROR yozadi va avvalgi etalonni o'zgartirmaydi
    mon = FileMonitor(watched, db)
    mon._reconcile_startup_state()
    assert any(
        e["event_type"] == "SECURITY_ERROR" and e["path"] == str(dir_link)
        for e in db.get_events(20)
    )
    assert {r["path"]: r["sha256"] for r in db.get_all_baseline()} == initial_hashes


def test_monitor_files_scope_rename_inside_and_stop_restart(
    tmp_path: Path, monkeypatch
) -> None:
    db = _make_db(tmp_path)
    folder = tmp_path / "docs"
    folder.mkdir()
    target = folder / "original.txt"
    renamed = folder / "renamed.txt"
    target.write_text("content-1", encoding="utf-8")
    db.replace_baseline([_file_record(target)], targets=[target])

    mon = FileMonitor(None, db, target_files=[target])
    mon.start()
    try:
        target.rename(renamed)
        mon._moved(str(target), str(renamed))
        events = db.get_events(10)
        assert any(
            e["event_type"] == "MOVED"
            and Path(e["path"]).resolve() == target.resolve()
            and str(renamed.resolve()) in (e.get("details") or "")
            for e in events
        )
    finally:
        mon.stop()

    # Stop -> qayta Start muammosiz ishlashi kerak
    renamed.rename(target)
    mon.start()
    try:
        assert mon._observer is not None and mon._observer.is_alive()
    finally:
        mon.stop()
        assert mon._observer is None


def test_backup_restore_verifies_post_replace_hash_and_matching_paths(
    tmp_path: Path, monkeypatch
) -> None:
    from fim_app.core import backups as backups_mod
    from fim_app.core.backups import matching_baseline_paths

    db = _make_db(tmp_path)
    folder = tmp_path / "files"
    folder.mkdir()
    copy_a = folder / "a.txt"
    copy_b = folder / "b.txt"
    payload = b"identical-content"
    copy_a.write_bytes(payload)
    copy_b.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    db.replace_baseline([_file_record(copy_a), _file_record(copy_b)], targets=[copy_a, copy_b])
    matched = matching_baseline_paths(db.get_all_baseline(), digest)
    assert sorted(matched) == sorted([str(copy_a.resolve()), str(copy_b.resolve())])

    store = BackupStore(tmp_path / "backups")
    store.store_file(copy_a, digest)

    # Tiklashdan keyin yakuniy fayl xeshi ham tekshiriladi
    real_calc = backups_mod.calculate_sha256

    def broken_post_hash(path, *args, **kwargs):
        if Path(path).resolve() == copy_a.resolve():
            return "0" * 64
        return real_calc(path, *args, **kwargs)

    monkeypatch.setattr(backups_mod, "calculate_sha256", broken_post_hash)
    with pytest.raises(OSError, match="xesh|xeş"):
        store.restore_file(copy_a, digest, allowed_targets=[copy_a, copy_b])


def test_ui_controller_file_selection_overwrite_guard_restore_consent_and_event_columns(
    tmp_path: Path, monkeypatch
) -> None:
    pytest.importorskip("tkinter")
    import threading
    from types import SimpleNamespace
    from fim_app.config.preferences import AppPreferences
    from fim_app.ui import app as ui_app_mod
    from fim_app.ui.app import FIMDashboard

    db = _make_db(tmp_path)
    store = BackupStore(tmp_path / "backups")

    class FakeVar:
        def __init__(self, value: str = "") -> None:
            self.value = value
        def get(self) -> str:
            return self.value
        def set(self, value: str) -> None:
            self.value = value

    class FakeWidget:
        def __init__(self) -> None:
            self.text = ""
            self.rows: list[tuple] = []
            self._counter = 0
        def config(self, **kw) -> None:
            if "text" in kw:
                self.text = str(kw["text"])
        def configure(self, **kw) -> None:
            self.config(**kw)
        def get_children(self) -> list[str]:
            return [f"r{i}" for i in range(len(self.rows))]
        def delete(self, _item) -> None:
            self.rows.clear()
        def insert(self, _parent, _idx, values=(), tags=()) -> str:
            self._counter += 1
            self.rows.append((values, tags))
            return f"r{self._counter}"
        def item(self, iid: str, option: str | None = None):
            idx = int(str(iid).lstrip("r")) - 1
            vals = self.rows[idx][0] if 0 <= idx < len(self.rows) else ()
            if option == "values":
                return vals
            return {"values": vals}
        def selection(self):
            return ()

    def _build_controller(target_db: Database) -> FIMDashboard:
        dash = FIMDashboard.__new__(FIMDashboard)
        dash.database = target_db
        dash.backup_store = store
        dash.preferences = AppPreferences()
        dash.preferences_path = tmp_path / "ui_settings.json"
        dash.folder = FakeVar("")
        dash.status = FakeVar("")
        dash._selection_mode = "folder"
        dash._selected_files = []
        dash._selection_display = ""
        dash.monitor = None
        dash._closing = False
        dash._current_screen = "files"
        dash._event_rows = {}
        dash._baseline_rows_cache = []
        dash._last_files_comparison = None
        dash._last_files_findings = None
        dash._last_files_diff_count = None
        dash._local_monitor_failure_reported = False
        dash.background_status = FakeVar("Fon kuzatuvi: O‘CHIQ")
        dash._background_was_active = False
        dash._background_stop_requested = False
        dash._background_failure_reported = False
        dash._background_start_requested_at = None
        dash._poll_after_id = None
        dash._pending_after_ids = set()
        dash.event_search = FakeVar("")
        dash.risk_filter = FakeVar("Barcha darajalar")
        dash.files_search = FakeVar("")
        dash.table = FakeWidget()
        dash.files_table = FakeWidget()
        dash.backup_table = FakeWidget()
        dash.backup_path_label = FakeWidget()
        dash.bak_card_count = FakeWidget()
        dash.bak_card_size = FakeWidget()
        dash.bak_card_verified = FakeWidget()
        dash.files_card_total = FakeWidget()
        dash.files_card_size = FakeWidget()
        dash.files_card_changed = FakeWidget()
        dash.files_card_root = FakeWidget()
        dash.metric_files = FakeWidget()
        dash.metric_events = FakeWidget()
        dash.metric_integrity = FakeWidget()
        dash.metric_state = FakeWidget()
        dash.mon_card_local = FakeWidget()
        dash.mon_card_bg = FakeWidget()
        dash.mon_card_debounce = FakeWidget()
        dash.background_status_label = FakeWidget()
        dash.root = SimpleNamespace(
            winfo_exists=lambda: True,
            tk=SimpleNamespace(splitlist=lambda val: tuple(val.split())),
        )
        return dash

    dash = _build_controller(db)
    done_event = threading.Event()
    dash._safe_after = lambda _ms, cb: (cb(), done_event.set())[-1]

    dir_x = tmp_path / "dir_x"
    dir_y = tmp_path / "dir_y"
    dir_x.mkdir()
    dir_y.mkdir()
    f1 = dir_x / "one.txt"
    f2 = dir_y / "two.txt"
    f1.write_text("first-v1", encoding="utf-8")
    f2.write_text("second-v1", encoding="utf-8")

    monkeypatch.setattr(ui_app_mod.messagebox, "showinfo", lambda *a, **kw: None)
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda *a, **kw: None)
    monkeypatch.setattr(ui_app_mod.messagebox, "showerror", lambda *a, **kw: (_ for _ in ()).throw(AssertionError(a)))

    # 1. Bitta fayl tanlash va dialog bekor qilinsa avvalgi tanlov saqlanishi
    monkeypatch.setattr(ui_app_mod.filedialog, "askopenfilename", lambda **_kw: str(f1))
    dash._choose_single_file()
    assert dash._resolve_ui_target_selection() == ("files", [str(f1.resolve())])

    monkeypatch.setattr(ui_app_mod.filedialog, "askopenfilename", lambda **_kw: "")
    dash._choose_single_file()
    assert dash._resolve_ui_target_selection() == ("files", [str(f1.resolve())])

    dash._scan_baseline()
    assert done_event.wait(3)
    assert db.count_baseline() == 1
    assert db.verify_baseline_targets([f1])

    # 2. Bir nechta fayl (turli papkalardan, dublikat va Tcl string qaytarganda ham) + bekor qilish
    done_event.clear()
    monkeypatch.setattr(ui_app_mod.filedialog, "askopenfilenames", lambda **_kw: f"{f1} {f2} {f1}")
    dash._choose_multiple_files()
    assert dash._resolve_ui_target_selection() == ("files", sorted([str(f1.resolve()), str(f2.resolve())]))

    monkeypatch.setattr(ui_app_mod.filedialog, "askopenfilenames", lambda **_kw: ())
    dash._choose_multiple_files()
    assert dash._resolve_ui_target_selection() == ("files", sorted([str(f1.resolve()), str(f2.resolve())]))

    # Eski etalonni yangilashdan oldin ogohlantirish (rad etilsa eski etalon o‘zgarmaydi)
    prompts: list[tuple[str, str]] = []
    monkeypatch.setattr(ui_app_mod.messagebox, "askyesno", lambda title, msg, **_kw: prompts.append((title, msg)) or False)
    dash._scan_baseline()
    assert prompts and "Etalonni yangilashni tasdiqlang" in prompts[-1][0]
    assert db.count_baseline() == 1

    # Tasdiqlansa ikkala fayl ham etalonga yoziladi
    monkeypatch.setattr(ui_app_mod.messagebox, "askyesno", lambda title, msg, **_kw: prompts.append((title, msg)) or True)
    dash._scan_baseline()
    assert done_event.wait(3)
    assert db.count_baseline() == 2
    assert db.verify_baseline_targets([f1, f2])

    # 3. Jild rejimiga o‘tish stale fayl tanlovini aralashtirib yubormasligi
    monkeypatch.setattr(ui_app_mod.filedialog, "askdirectory", lambda **_kw: str(dir_x))
    dash._choose_folder()
    assert dash._resolve_ui_target_selection() == ("folder", str(dir_x.resolve()))
    assert dash._selected_files == []

    # 4. Dastur qayta ochilganda saqlangan etalon scope avtomatik tiklanishi (files scope)
    reopened = _build_controller(db)
    reopened_warnings: list[tuple[str, str]] = []
    reopened._safe_after = lambda _ms, cb: cb()
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda t, m, **_kw: reopened_warnings.append((t, m)))
    reopened._restore_baseline_selection_state()
    assert reopened._resolve_ui_target_selection() == ("files", sorted([str(f1.resolve()), str(f2.resolve())]))
    assert not reopened_warnings

    # Yo‘qolgan fayl bo‘lsa ham ogohlantirish chiqadi, lekin imzolangan scope saqlanadi
    f2.unlink()
    reopened_missing = _build_controller(db)
    reopened_missing._safe_after = lambda _ms, cb: cb()
    reopened_missing._restore_baseline_selection_state()
    assert reopened_missing._resolve_ui_target_selection() == ("files", sorted([str(f1.resolve()), str(f2.resolve())]))
    assert any("topilmadi" in t.lower() for t, _m in reopened_warnings)
    f2.write_text("second-v1", encoding="utf-8")

    # 5. Hodisalar jurnali jadvaliga fayl nomi, to‘liq manzil, hodisa turi va vaqt yozilishi
    f1.write_text("first-tampered", encoding="utf-8")
    findings = scanner.verify_integrity_against_baseline(db)
    scanner.record_comparison_events(db, findings)
    dash._refresh_events()
    first_row_vals, _tags = dash.table.rows[0]
    assert first_row_vals[4] == "one.txt"
    assert first_row_vals[5] == str(f1.resolve())
    assert "o‘zgartirildi" in first_row_vals[2].lower()
    assert first_row_vals[1]

    # 6. Tiklash faqat foydalanuvchi roziligi bilan bajarilishi va RESTORED hodisasi yozilishi
    monkeypatch.setattr(ui_app_mod.messagebox, "askyesno", lambda *_a, **_kw: False)
    dash._restore_baseline_path(str(f1.resolve()))
    assert f1.read_text(encoding="utf-8") == "first-tampered"

    monkeypatch.setattr(ui_app_mod.messagebox, "askyesno", lambda *_a, **_kw: True)
    dash._restore_baseline_path(str(f1.resolve()))
    assert f1.read_text(encoding="utf-8") == "first-v1"
    assert any(e["event_type"] == "RESTORED" for e in db.get_events(10))

    # Bir xil SHA-256 ga ega ikkita fayldan tiklashda aniq fayl tanlovi so‘ralishi
    same_a = dir_x / "dup_a.txt"
    same_b = dir_y / "dup_b.txt"
    same_a.write_text("shared-body", encoding="utf-8")
    same_b.write_text("shared-body", encoding="utf-8")
    dup_digest = hashlib.sha256(b"shared-body").hexdigest()
    store.store_file(same_a, dup_digest)
    db.replace_baseline([_file_record(same_a), _file_record(same_b)], targets=[same_a, same_b])
    same_b.write_text("dirty-b", encoding="utf-8")
    dash.backup_table.rows = [((dup_digest, "a, b", "11 B", "now", "ok"), ())]
    dash.backup_table.selection = lambda: ("r1",)
    prompted_choices: list[list[str]] = []
    monkeypatch.setattr(dash, "_prompt_backup_target_path", lambda _d, cands: prompted_choices.append(cands) or str(same_b.resolve()))
    dash._restore_selected_backup_snapshot()
    assert prompted_choices and sorted(prompted_choices[0]) == sorted([str(same_a.resolve()), str(same_b.resolve())])
    assert same_b.read_text(encoding="utf-8") == "shared-body"

    # Tiklash muvaffaqiyatli bo‘lib, jurnal yozuvi xato bersa ajratilgan ogohlantirish chiqishi
    same_b.write_text("dirty-again", encoding="utf-8")
    split_warnings: list[tuple[str, str]] = []
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda t, m, **_kw: split_warnings.append((t, m)))
    monkeypatch.setattr(db, "add_event", lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("Jurnal qulfi xatosi")))
    dash._restore_baseline_path(str(same_b.resolve()))
    assert same_b.read_text(encoding="utf-8") == "shared-body"
    assert any("jurnaliga yozishda xato" in t.lower() for t, _m in split_warnings)

    # 7. Monitoring faol bo‘lganda manzilni almashtirish tasdiq so‘rashi
    class StubMonitor:
        def __init__(self) -> None:
            self.stopped = False
        def stop(self) -> None:
            self.stopped = True

    stub_mon = StubMonitor()
    dash.monitor = stub_mon
    monkeypatch.setattr(ui_app_mod.messagebox, "askyesno", lambda *_a, **_kw: False)
    assert dash._confirm_target_switch_if_monitoring() is False
    assert stub_mon.stopped is False

    monkeypatch.setattr(ui_app_mod.messagebox, "askyesno", lambda *_a, **_kw: True)
    assert dash._confirm_target_switch_if_monitoring() is True
    assert stub_mon.stopped is True
    assert dash.monitor is None

    # 8. Fon kuzatuvi kutilmaganda to‘xtasa worker.log sababini chiqarishi
    poll_warnings: list[tuple[str, str]] = []
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda t, m, **_kw: poll_warnings.append((t, m)))
    monkeypatch.setattr(ui_app_mod, "background_worker_status", lambda: (False, None))
    monkeypatch.setattr(ui_app_mod, "last_worker_error_line", lambda: "worker log sababi: ruxsat rad etildi")
    dash._closing = True  # keyingi _safe_after timer rejalashtirilmasligi uchun
    dash._background_was_active = True
    dash._background_stop_requested = False
    dash._background_failure_reported = False
    dash._closing = False
    dash._safe_after = lambda *_a, **_kw: None
    dash._poll_background_status()
    assert any("worker log sababi: ruxsat rad etildi" in m for _t, m in poll_warnings)

    # 9. Folder scope qayta ochilganda tiklanishi va yo‘qolgan jildda ogohlantirish chiqishi
    db_folder = _make_db(tmp_path / "folder_scope_db")
    watched_dir = tmp_path / "watched_restore"
    watched_dir.mkdir()
    wf = watched_dir / "item.txt"
    wf.write_text("ok", encoding="utf-8")
    db_folder.replace_baseline([_file_record(wf)], root=watched_dir)
    reopened_folder = _build_controller(db_folder)
    folder_warnings: list[tuple[str, str]] = []
    reopened_folder._safe_after = lambda _ms, cb: cb()
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda t, m, **_kw: folder_warnings.append((t, m)))
    reopened_folder._restore_baseline_selection_state()
    assert reopened_folder._resolve_ui_target_selection() == ("folder", str(watched_dir.resolve()))
    assert not folder_warnings

    wf.unlink()
    watched_dir.rmdir()
    reopened_missing_folder = _build_controller(db_folder)
    reopened_missing_folder._safe_after = lambda _ms, cb: cb()
    reopened_missing_folder._restore_baseline_selection_state()
    assert reopened_missing_folder._resolve_ui_target_selection() == ("folder", str(watched_dir.resolve()))
    assert any("jildi mavjud emas" in t.lower() for t, _m in folder_warnings)

    # 10. HMAC buzilgan bazada startup scope tiklanmasligi va ogohlantirish berilishi
    with sqlite3.connect(db.database_path) as conn:
        conn.execute(
            "UPDATE security_metadata SET value=? WHERE key='baseline_hmac'",
            ("0" * 64,),
        )
    reopened_tampered = _build_controller(db)
    tampered_warnings: list[tuple[str, str]] = []
    reopened_tampered._safe_after = lambda _ms, cb: cb()
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda t, m, **_kw: tampered_warnings.append((t, m)))
    reopened_tampered._restore_baseline_selection_state()
    assert reopened_tampered._resolve_ui_target_selection() == (None, None)
    assert any("yaxlitligi tasdiqlanmadi" in t.lower() for t, _m in tampered_warnings)


def test_windows_case_preservation_and_case_insensitive_dedup(
    tmp_path: Path, monkeypatch
) -> None:
    from fim_app.core.alerts import AlertManager

    if os.name != "nt":
        monkeypatch.setattr(os.path, "normcase", lambda value: os.fspath(value).lower())

    mixed_dir = tmp_path / "MixedCaseRoot" / "SubFolder"
    other_dir = tmp_path / "OtherMixedDir"
    mixed_dir.mkdir(parents=True)
    other_dir.mkdir(parents=True)
    file_one = mixed_dir / "ReportFile.TXT"
    file_two = other_dir / "AuditItem.Log"
    file_one.write_text("alpha-case", encoding="utf-8")
    file_two.write_text("beta-case", encoding="utf-8")

    # 1. Folder scope original yozilishni saqlashi va kichik/katta harf farqiga qaramay verify_baseline_root mos kelishi
    db_folder = _make_db(tmp_path / "case_folder_db")
    db_folder.replace_baseline([_file_record(file_one)], root=mixed_dir)
    expected_root = str(mixed_dir.resolve())
    assert expected_root != expected_root.lower()
    assert db_folder.get_baseline_scope() == ("folder", expected_root)
    assert db_folder.verify_baseline_root(expected_root)
    if os.name == "nt":
        assert db_folder.verify_baseline_root(expected_root.lower())

    # Avvalgi normcase qilingan legacy baseline_root yozuvi ham verify_baseline_root bilan mos kelishi
    db_legacy = _make_db(tmp_path / "legacy_lower_root_db")
    legacy_lower = expected_root.lower()
    with sqlite3.connect(db_legacy.database_path) as conn:
        conn.execute(
            "INSERT INTO security_metadata(key,value) VALUES('baseline_root',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (legacy_lower,),
        )
        sig = db_legacy.integrity.sign_value([], context={"root": legacy_lower})
        conn.execute(
            "INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (sig,),
        )
    assert db_legacy.verify_baseline_integrity()
    assert db_legacy.verify_baseline_root(mixed_dir)

    # 2. Bir xil fayl turlicha registrda berilsa dublikat olib tashlanib, asl registr saqlanishi
    db_files = _make_db(tmp_path / "case_files_db")
    p1 = str(file_one.resolve())
    p2 = str(file_two.resolve())
    db_files.replace_baseline(
        [_file_record(file_one), _file_record(file_two)],
        targets=[p1, p1.lower(), p2],
    )
    scope_type, scope_val = db_files.get_baseline_scope()
    assert scope_type == "files"
    assert sorted(scope_val) == sorted([p1, p2])
    assert p1 in scope_val and p2 in scope_val
    assert p1.lower() not in scope_val

    # 3. AlertManager asl registrni saqlab, registrdan qat'i nazar dublikatlarni ushlab qolishi
    alerts = AlertManager(cooldown_seconds=60.0)
    first_alert = alerts.evaluate({"event_type": "MODIFIED", "path": p1, "new_sha256": "a" * 64})
    assert first_alert is not None
    assert first_alert.path == p1
    assert p1 in first_alert.message
    dup_alert = alerts.evaluate({"event_type": "MODIFIED", "path": p1.lower(), "new_sha256": "a" * 64})
    assert dup_alert is None

    # 4. UI controller qayta tiklash va ko'p fayl tanlashda registrni buzmasligi
    pytest.importorskip("tkinter")
    from types import SimpleNamespace
    from fim_app.config.preferences import AppPreferences
    from fim_app.ui import app as ui_app_mod
    from fim_app.ui.app import FIMDashboard

    class FakeVar:
        def __init__(self, value: str = "") -> None:
            self.value = value
        def get(self) -> str:
            return self.value
        def set(self, value: str) -> None:
            self.value = value

    class FakeWidget:
        def config(self, **_kw) -> None:
            pass
        def configure(self, **_kw) -> None:
            pass

    def _mini_controller(target_db: Database) -> FIMDashboard:
        ctrl = FIMDashboard.__new__(FIMDashboard)
        ctrl.database = target_db
        ctrl.backup_store = BackupStore(tmp_path / "backups_case")
        ctrl.preferences = AppPreferences()
        ctrl.preferences_path = tmp_path / "ui_settings_case.json"
        ctrl.folder = FakeVar("")
        ctrl.status = FakeVar("")
        ctrl._selection_mode = "folder"
        ctrl._selected_files = []
        ctrl._selection_display = ""
        ctrl.monitor = None
        ctrl._closing = False
        ctrl._pending_after_ids = set()
        ctrl._poll_after_id = None
        ctrl._last_files_comparison = None
        ctrl._last_files_findings = None
        ctrl._last_files_diff_count = None
        ctrl.root = SimpleNamespace(
            winfo_exists=lambda: True,
            tk=SimpleNamespace(splitlist=lambda val: tuple(val.split())),
        )
        ctrl._safe_after = lambda _ms, cb: cb()
        return ctrl

    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda *_a, **_kw: None)

    reopened_folder = _mini_controller(db_folder)
    reopened_folder._restore_baseline_selection_state()
    assert reopened_folder._resolve_ui_target_selection() == ("folder", expected_root)
    assert reopened_folder.folder.get() == expected_root

    reopened_files = _mini_controller(db_files)
    reopened_files._restore_baseline_selection_state()
    restored_mode, restored_paths = reopened_files._resolve_ui_target_selection()
    assert restored_mode == "files"
    assert sorted(restored_paths) == sorted([p1, p2])
    assert all(item != item.lower() for item in restored_paths)

    picker = _mini_controller(db_files)
    monkeypatch.setattr(ui_app_mod.filedialog, "askopenfilenames", lambda **_kw: (p1, p1.lower(), p2))
    picker._choose_multiple_files()
    picked_mode, picked_paths = picker._resolve_ui_target_selection()
    assert picked_mode == "files"
    assert sorted(picked_paths) == sorted([p1, p2])

    assert not db_folder.verify_baseline_root(other_dir)
    assert not db_folder.verify_baseline_root(tmp_path / "DoesNotExistFolder")
    reopened_db = Database(db_folder.database_path, BaselineIntegrity(db_folder.integrity.key_path))
    assert reopened_db.get_baseline_scope() == ("folder", expected_root)
    assert len(reopened_db.get_all_baseline()) == 1


def test_forensic_diagnostics_files_compare_navigation_and_settings_reload(
    tmp_path: Path, monkeypatch
) -> None:
    # 1. Linux/POSIX kataloglarida registr farqlanishi va UNC/mavjud bo'lmagan yo'l tekshiruvi
    if os.name != "nt":
        upper_dir = tmp_path / "LinuxCaseDir"
        lower_dir = tmp_path / "linuxcasedir"
        upper_dir.mkdir()
        lower_dir.mkdir()
        posix_db = _make_db(tmp_path / "posix_case_db")
        f_upper = upper_dir / "item.txt"
        f_upper.write_text("linux-upper", encoding="utf-8")
        posix_db.replace_baseline([_file_record(f_upper)], root=upper_dir)
        assert posix_db.verify_baseline_root(upper_dir)
        assert not posix_db.verify_baseline_root(lower_dir)

    db = _make_db(tmp_path / "forensic_db")
    watched = tmp_path / "WatchedFolder"
    watched.mkdir()
    sample = watched / "Config.ini"
    sample.write_text("v1", encoding="utf-8")
    db.replace_baseline([_file_record(sample)], root=watched)

    # 2. _event_guard_path property haqiqiy Path qaytarishi va xavfsizlik diagnostikasi matni
    assert isinstance(db._event_guard_path, Path)
    assert str(db._event_guard_path).endswith(".db.event.guard")

    pytest.importorskip("tkinter")
    import threading
    from types import SimpleNamespace
    from fim_app.config.preferences import AppPreferences, load_preferences
    from fim_app.ui import app as ui_app_mod
    from fim_app.ui.app import FIMDashboard

    class FakeVar:
        def __init__(self, value: object = "") -> None:
            self.value = value
        def get(self):
            return self.value
        def set(self, value) -> None:
            self.value = value

    class FakeWidget:
        def __init__(self) -> None:
            self.text = ""
            self.fg = None
            self.bg = None
            self.rows: list[tuple] = []
            self._counter = 0
            self.content = ""
        def config(self, **kw) -> None:
            if "text" in kw:
                self.text = str(kw["text"])
            if "fg" in kw:
                self.fg = kw["fg"]
            if "bg" in kw:
                self.bg = kw["bg"]
        def configure(self, **kw) -> None:
            self.config(**kw)
        def get_children(self) -> list[str]:
            return [f"r{i}" for i in range(len(self.rows))]
        def delete(self, *args) -> None:
            if len(args) == 2:
                self.content = ""
            else:
                self.rows.clear()
        def insert(self, *args, **kw) -> str:
            if len(args) >= 2 and isinstance(args[0], str) and args[0] in {"1.0", "end"}:
                self.content += str(args[1])
                return ""
            values = kw.get("values", ())
            tags = kw.get("tags", ())
            self._counter += 1
            self.rows.append((values, tags))
            return f"r{self._counter}"
        def see(self, *_a) -> None:
            pass
        def selection(self):
            return ()
        def tkraise(self) -> None:
            pass
        def winfo_children(self):
            return []

    ctrl = FIMDashboard.__new__(FIMDashboard)
    ctrl.database = db
    ctrl.backup_store = BackupStore(tmp_path / "forensic_backups")
    ctrl.preferences_path = tmp_path / "ui_settings.json"
    ctrl.preferences = load_preferences(ctrl.preferences_path)
    ctrl.folder = FakeVar(str(watched.resolve()))
    ctrl.status = FakeVar("")
    ctrl._selection_mode = "folder"
    ctrl._selected_files = []
    ctrl._selection_display = str(watched.resolve())
    ctrl.monitor = None
    ctrl._closing = False
    ctrl._current_screen = "dashboard"
    ctrl._event_rows = {}
    ctrl._baseline_rows_cache = []
    ctrl._last_files_comparison = None
    ctrl._last_files_findings = None
    ctrl._last_files_diff_count = None
    ctrl._local_monitor_failure_reported = False
    ctrl.background_status = FakeVar("Fon kuzatuvi: O‘CHIQ")
    ctrl._background_was_active = False
    ctrl._background_stop_requested = False
    ctrl._background_failure_reported = False
    ctrl._background_start_requested_at = None
    ctrl._poll_after_id = None
    ctrl._pending_after_ids = set()
    ctrl.screens = {
        k: FakeWidget()
        for k in ("dashboard", "monitor", "files", "events", "security", "backup", "reports", "settings", "about")
    }
    ctrl._nav_buttons = {
        k: (FakeWidget(), FakeWidget(), FakeWidget(), FakeWidget())
        for k in ctrl.screens
    }

    # Settings UI vars
    ctrl.pref_debounce = FakeVar(str(ctrl.preferences.debounce_seconds))
    ctrl.pref_cooldown = FakeVar(str(ctrl.preferences.alert_cooldown_seconds))
    ctrl.pref_event_limit = FakeVar(str(ctrl.preferences.event_display_limit))
    ctrl.pref_chunk_kb = FakeVar(str(ctrl.preferences.scan_chunk_size_kb))
    ctrl.pref_popup_enabled = FakeVar(bool(ctrl.preferences.popup_alerts_enabled))
    ctrl.settings_path_labels = {
        k: FakeWidget()
        for k in ("app_data", "database", "key_path", "backups", "prefs", "worker_log")
    }

    # Security / Dashboard / Files / Other widgets
    ctrl.sec_card_baseline = FakeWidget()
    ctrl.sec_card_journal = FakeWidget()
    ctrl.sec_card_key = FakeWidget()
    ctrl.sec_card_path = FakeWidget()
    ctrl.security_diag_text = FakeWidget()
    ctrl.files_search = FakeVar("")
    ctrl.files_table = FakeWidget()
    ctrl.files_card_total = FakeWidget()
    ctrl.files_card_size = FakeWidget()
    ctrl.files_card_changed = FakeWidget()
    ctrl.files_card_root = FakeWidget()
    ctrl.table = FakeWidget()
    ctrl.event_search = FakeVar("")
    ctrl.risk_filter = FakeVar("Barcha darajalar")
    ctrl.metric_files = FakeWidget()
    ctrl.metric_events = FakeWidget()
    ctrl.metric_integrity = FakeWidget()
    ctrl.metric_state = FakeWidget()
    ctrl.mon_card_local = FakeWidget()
    ctrl.mon_card_bg = FakeWidget()
    ctrl.mon_card_debounce = FakeWidget()
    ctrl.monitor_table = FakeWidget()
    ctrl.reports_table = FakeWidget()
    ctrl.report_bars_container = FakeWidget()
    ctrl.rep_card_baseline = FakeWidget()
    ctrl.rep_card_total = FakeWidget()
    ctrl.rep_card_critical = FakeWidget()
    ctrl.rep_card_other = FakeWidget()
    ctrl.backup_table = FakeWidget()
    ctrl.backup_path_label = FakeWidget()
    ctrl.bak_card_count = FakeWidget()
    ctrl.bak_card_size = FakeWidget()
    ctrl.bak_card_verified = FakeWidget()
    ctrl.root = SimpleNamespace(winfo_exists=lambda: True)

    ctrl._refresh_reports_page = lambda: None

    done_event = threading.Event()
    callback_errors: list[BaseException] = []

    def _run_after(_ms: int, cb) -> None:
        try:
            cb()
        except BaseException as exc:  # pragma: no cover - test diagnostic
            callback_errors.append(exc)
        finally:
            done_event.set()

    ctrl._safe_after = _run_after
    monkeypatch.setattr(ui_app_mod.messagebox, "showinfo", lambda *_a, **_kw: None)
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda *_a, **_kw: None)

    # 2b. Security Diagnostics ekranida bound method matni chiqmasligi
    ctrl.show_screen("security")
    diag_out = ctrl.security_diag_text.content
    assert str(db._event_guard_path) in diag_out
    assert "bound method" not in diag_out.lower()
    assert "TASDIQLANDI" in diag_out

    # Guard fayl o'chirilganda ham xato bilan ishlashi va real yo'lni ko'rsatishi
    db._event_guard_path.unlink()
    ctrl._run_security_diagnostics()
    assert "XATO / TOPILMADI" in ctrl.security_diag_text.content
    assert str(db._event_guard_path) in ctrl.security_diag_text.content
    # Guard faylni tiklab qo'yamiz (keyingi bosqichlar uchun toza jurnal)
    db._write_event_guard()

    # 3. Files sahifasida solishtirish natijasi sahifalar orasida almashganda saqlanishi
    ctrl.show_screen("files")
    assert ctrl.files_card_changed.text == "Tekshirilmagan"

    sample.write_text("v2-modified", encoding="utf-8")
    done_event.clear()
    ctrl._compare_files_with_disk()
    assert done_event.wait(timeout=5.0)
    assert not callback_errors
    assert ctrl.files_card_changed.text == "1 ta farq"
    assert any(vals[5] == "O‘zgargan" for vals, _tags in ctrl.files_table.rows)

    ctrl.show_screen("dashboard")
    ctrl.show_screen("files")
    assert ctrl.files_card_changed.text == "1 ta farq"
    assert any(vals[5] == "O‘zgargan" for vals, _tags in ctrl.files_table.rows)

    # Faylni avvalgi holatiga qaytarib yangi solishtirish qilinganda natija yangilanishi
    sample.write_text("v1", encoding="utf-8")
    done_event.clear()
    ctrl._compare_files_with_disk()
    assert done_event.wait(timeout=5.0)
    assert not callback_errors
    assert ctrl.files_card_changed.text == "0 ta farq"
    assert any(vals[5] == "Yaxlit" for vals, _tags in ctrl.files_table.rows)

    # 4. Sozlamalar sahifasida saqlanmagan qiymatlar chiqib qaytganda asl holatiga qaytishi
    ctrl.show_screen("settings")
    assert ctrl.pref_debounce.get() == "0.5"
    assert ctrl.pref_popup_enabled.get() is True

    # Foydalanuvchi qiymatlarni o'zgartiradi, lekin Saqlashni bosmaydi
    ctrl.pref_debounce.set("4.5")
    ctrl.pref_cooldown.set("120")
    ctrl.pref_event_limit.set("500")
    ctrl.pref_chunk_kb.set("2048")
    ctrl.pref_popup_enabled.set(False)
    ctrl.show_screen("dashboard")
    ctrl.show_screen("settings")
    assert ctrl.pref_debounce.get() == "0.5"
    assert ctrl.pref_cooldown.get() == "30.0"
    assert ctrl.pref_event_limit.get() == "150"
    assert ctrl.pref_chunk_kb.get() == "1024"
    assert ctrl.pref_popup_enabled.get() is True

    # Endi o'zgartirib Saqlashni bosadi -> qayta ochish va restartda ham saqlanishi
    ctrl.pref_debounce.set("2.0")
    ctrl.pref_cooldown.set("90")
    ctrl.pref_event_limit.set("300")
    ctrl.pref_chunk_kb.set("2048")
    ctrl.pref_popup_enabled.set(False)
    ctrl._save_preferences_action()
    ctrl.show_screen("dashboard")
    ctrl.show_screen("settings")
    assert ctrl.pref_debounce.get() == "2.0"
    assert ctrl.pref_cooldown.get() == "90.0"
    assert ctrl.pref_event_limit.get() == "300"
    assert ctrl.pref_chunk_kb.get() == "2048"
    assert ctrl.pref_popup_enabled.get() is False

    restarted_prefs = load_preferences(ctrl.preferences_path)
    assert restarted_prefs == AppPreferences(
        debounce_seconds=2.0,
        alert_cooldown_seconds=90.0,
        event_display_limit=300,
        scan_chunk_size_kb=2048,
        popup_alerts_enabled=False,
    )

    # Standart holatga qaytarish
    ctrl._reset_preferences_action()
    assert ctrl.pref_debounce.get() == "0.5"
    assert ctrl.pref_cooldown.get() == "30.0"
    assert ctrl.pref_event_limit.get() == "150"
    assert ctrl.pref_chunk_kb.get() == "1024"
    assert ctrl.pref_popup_enabled.get() is True
    assert load_preferences(ctrl.preferences_path) == AppPreferences()



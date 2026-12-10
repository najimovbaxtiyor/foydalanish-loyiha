from pathlib import Path
import sqlite3

from fim_app import background


def test_read_worker_pid_returns_positive_pid(tmp_path: Path, monkeypatch) -> None:
    pid_file = tmp_path / "worker.pid"
    pid_file.write_text("12345", encoding="ascii")
    monkeypatch.setattr(background, "PID_FILE", pid_file)
    assert background._read_worker_pid() == 12345


def test_read_worker_pid_rejects_invalid_and_nonpositive_values(
    tmp_path: Path, monkeypatch
) -> None:
    pid_file = tmp_path / "worker.pid"
    monkeypatch.setattr(background, "PID_FILE", pid_file)
    for value in ("", "not-a-pid", "0", "-12"):
        pid_file.write_text(value, encoding="ascii")
        assert background._read_worker_pid() is None


def test_read_worker_pid_handles_missing_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(background, "PID_FILE", tmp_path / "missing.pid")
    assert background._read_worker_pid() is None


def test_non_windows_worker_mutex_probe_is_false(monkeypatch) -> None:
    monkeypatch.setattr(background.os, "name", "posix")
    assert background._worker_mutex_is_active() is False


def test_background_worker_status_is_inactive_off_windows(monkeypatch) -> None:
    monkeypatch.setattr(background.os, "name", "posix")
    assert background.background_worker_status() == (False, None)


def test_read_worker_pid_propagates_symlink_permission_error(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "real.pid"
    target.write_text("123", encoding="ascii")
    link = tmp_path / "worker.pid"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        return
    monkeypatch.setattr(background, "PID_FILE", link)
    try:
        background._read_worker_pid()
        raise AssertionError("Symlink PID_FILE uchun PermissionError kutilgan edi")
    except PermissionError:
        pass


def test_windows_pid_is_running_handles_openprocess_errors_and_still_active(monkeypatch) -> None:
    state = {"handle": 42, "open_err": 0, "exit_ok": True, "exit_err": 0, "exit_code": 259, "closed": []}
    last_err = {"val": 0}

    class FakeKernel32:
        class OpenProcess:
            argtypes = []
            restype = None
            def __new__(cls, access, inherit, pid):
                return state["handle"]
        class GetExitCodeProcess:
            argtypes = []
            restype = None
            def __new__(cls, handle, out_ptr):
                if state["exit_ok"]:
                    out_ptr._obj.value = state["exit_code"]
                    return True
                return False
        class CloseHandle:
            argtypes = []
            restype = None
            def __new__(cls, handle):
                state["closed"].append(handle)
                return True

    monkeypatch.setattr(background, "os", type("FakeOS", (), {
        "name": "nt", "kill": background.os.kill, "path": background.os.path,
        "fspath": background.os.fspath, "environ": background.os.environ,
    })())
    monkeypatch.setattr(background.ctypes, "WinDLL", lambda *_a, **_kw: FakeKernel32(), raising=False)
    monkeypatch.setattr(background.ctypes, "set_last_error", lambda v: last_err.__setitem__("val", v), raising=False)
    monkeypatch.setattr(
        background.ctypes,
        "get_last_error",
        lambda: state["open_err"] if state["handle"] == 0 else state["exit_err"],
        raising=False,
    )

    # STILL_ACTIVE (259) -> True
    assert background._pid_is_running(555) is True
    assert state["closed"] == [42]

    # Exited (exit_code=0) -> False
    state["exit_code"] = 0
    assert background._pid_is_running(555) is False

    # GetExitCodeProcess failed -> OSError (must not silently report False)
    state["exit_ok"] = False
    state["exit_err"] = 6
    try:
        background._pid_is_running(555)
        raise AssertionError("GetExitCodeProcess xatosi OSError berishi kerak edi")
    except OSError:
        pass

    # OpenProcess NULL with ERROR_INVALID_PARAMETER (87) -> process does not exist -> False
    state["handle"] = 0
    state["open_err"] = 87
    assert background._pid_is_running(555) is False

    # OpenProcess NULL with ERROR_ACCESS_DENIED (5) -> PermissionError (never report inactive)
    state["open_err"] = 5
    try:
        background._pid_is_running(555)
        raise AssertionError("ERROR_ACCESS_DENIED PermissionError ko‘tarishi kerak edi")
    except PermissionError:
        pass


def test_worker_mutex_is_active_raises_on_create_mutex_failure(monkeypatch) -> None:
    class FakeKernel32:
        class CreateMutexW:
            argtypes = []
            restype = None
            def __new__(cls, *_args):
                return 0
        class CloseHandle:
            argtypes = []
            restype = None

    monkeypatch.setattr(background, "os", type("FakeOS", (), {
        "name": "nt", "path": background.os.path, "fspath": background.os.fspath,
    })())
    monkeypatch.setattr(background.ctypes, "WinDLL", lambda *_a, **_kw: FakeKernel32(), raising=False)
    monkeypatch.setattr(background.ctypes, "set_last_error", lambda _v: None, raising=False)
    monkeypatch.setattr(background.ctypes, "get_last_error", lambda: 5, raising=False)

    try:
        background._worker_mutex_is_active()
        raise AssertionError("CreateMutexW ACCESS_DENIED PermissionError berishi kerak edi")
    except PermissionError:
        pass


def test_background_worker_status_handles_missing_stale_and_live_pid(tmp_path: Path, monkeypatch) -> None:
    pid_file = tmp_path / "worker.pid"
    monkeypatch.setattr(background, "PID_FILE", pid_file)
    monkeypatch.setattr(background, "os", type("FakeOS", (), {
        "name": "nt", "path": background.os.path, "fspath": background.os.fspath,
    })())

    # Mutex active, PID file missing -> (True, None)
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: True)
    assert background.background_worker_status() == (True, None)

    # Mutex active, PID file contains dead PID -> (True, None)
    pid_file.write_text("9999", encoding="ascii")
    monkeypatch.setattr(background, "_pid_is_running", lambda _pid: False)
    assert background.background_worker_status() == (True, None)

    # Mutex active, PID file contains live PID -> (True, 9999)
    monkeypatch.setattr(background, "_pid_is_running", lambda _pid: True)
    assert background.background_worker_status() == (True, 9999)

    # Mutex inactive (worker crashed leaving stale PID) -> (False, None)
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: False)
    assert background.background_worker_status() == (False, None)


def test_start_and_stop_background_worker_lifecycle_and_flags(tmp_path: Path, monkeypatch) -> None:
    from contextlib import nullcontext

    watched = tmp_path / "watched"
    watched.mkdir()
    db_path = tmp_path / "fim.db"
    db_path.write_text("placeholder", encoding="ascii")
    pid_file = tmp_path / "worker.pid"
    stop_file = tmp_path / "worker.stop"
    pid_file.write_text("111", encoding="ascii")
    stop_file.write_text("stop", encoding="ascii")

    monkeypatch.setattr(background, "APP_DATA_DIR", tmp_path)
    monkeypatch.setattr(background, "DATABASE_PATH", db_path)
    monkeypatch.setattr(background, "PID_FILE", pid_file)
    monkeypatch.setattr(background, "STOP_FILE", stop_file)
    monkeypatch.setattr(background, "_worker_control_lock", lambda: nullcontext())
    monkeypatch.setattr(background, "_restrict_acl", lambda _p: None)
    monkeypatch.setattr(background, "os", type("FakeOS", (), {
        "name": "nt", "path": background.os.path, "fspath": background.os.fspath,
    })())

    class FakeDB:
        def __init__(self, _p):
            pass
        def verify_baseline_integrity(self):
            return True
        def verify_baseline_root(self, _d):
            return True

    monkeypatch.setattr(background, "Database", FakeDB)

    # Stop when worker inactive cleans stale control files and returns False
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: False)
    ok_stop, _msg = background.stop_background_worker()
    assert ok_stop is False
    assert not stop_file.exists()
    assert not pid_file.exists()

    # Duplicate start when mutex active returns False
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: True)
    pid_file.write_text("777", encoding="ascii")
    monkeypatch.setattr(background, "_pid_is_running", lambda _pid: True)
    ok_dup, msg_dup = background.start_background_worker(watched)
    assert ok_dup is False
    assert "777" in msg_dup

    # Fresh start uses CREATE_NO_WINDOW (without DETACHED_PROCESS) and DEVNULL
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: False)
    monkeypatch.setattr(background.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(background.subprocess, "DETACHED_PROCESS", 0x00000008, raising=False)
    monkeypatch.setattr(background.subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200, raising=False)
    recorded = {}

    class FakeProc:
        pid = 888
        returncode = None
        def poll(self):
            return None

    def fake_popen(cmd, **kwargs):
        recorded["cmd"] = cmd
        recorded["kwargs"] = kwargs
        return FakeProc()

    monkeypatch.setattr(background.subprocess, "Popen", fake_popen)
    ok_start, msg_start = background.start_background_worker(watched)
    assert ok_start is True
    assert "888" in msg_start
    assert (recorded["kwargs"]["creationflags"] & 0x08000000) == 0x08000000
    assert (recorded["kwargs"]["creationflags"] & 0x00000008) == 0
    assert recorded["kwargs"]["stdin"] == background.subprocess.DEVNULL
    assert recorded["kwargs"]["stdout"] == background.subprocess.DEVNULL
    assert recorded["kwargs"]["stderr"] == background.subprocess.DEVNULL

    # Stop when active writes worker.stop
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: True)
    ok_stop_active, _msg_stop = background.stop_background_worker()
    assert ok_stop_active is True
    assert stop_file.read_text(encoding="ascii") == "stop"


def _make_background_ui_harness(tmp_path: Path, monkeypatch, *, popup_enabled: bool = True):
    import hashlib
    from types import SimpleNamespace
    import pytest
    pytest.importorskip("tkinter")

    from fim_app.config.preferences import AppPreferences
    from fim_app.core.alerts import AlertManager
    from fim_app.core.backups import BackupStore
    from fim_app.security.baseline import BaselineIntegrity
    from fim_app.storage.database import Database
    from fim_app.ui import app as ui_app_mod
    from fim_app.ui.app import FIMDashboard

    db_path = tmp_path / "fim.db"
    key_path = tmp_path / "security.key"
    ui_db = Database(db_path, BaselineIntegrity(key_path))
    ui_db.initialize()
    bg_db = Database(db_path, BaselineIntegrity(key_path))
    bg_db.initialize()

    watched = tmp_path / "watched"
    watched.mkdir(exist_ok=True)
    tracked = watched / "important.txt"
    tracked.write_text("v1", encoding="utf-8")
    digest = hashlib.sha256(b"v1").hexdigest()
    st = tracked.stat()
    ui_db.replace_baseline(
        [{"path": str(tracked.resolve()), "sha256": digest, "size": st.st_size, "mtime_ns": st.st_mtime_ns}],
        root=watched,
    )

    class FakeVar:
        def __init__(self, value: object = "") -> None:
            self.value = value
        def get(self):
            return self.value
        def set(self, value) -> None:
            self.value = value

    class FakeTree:
        def __init__(self) -> None:
            self.rows: list[tuple[str, tuple, tuple]] = []
            self._selected: tuple[str, ...] = ()
            self._focused: str | None = None
            self._counter = 0
            self.text = ""
            self.fg = None
            self.content = ""
        def config(self, **kw) -> None:
            if "text" in kw:
                self.text = str(kw["text"])
            if "fg" in kw:
                self.fg = kw["fg"]
        def configure(self, **kw) -> None:
            self.config(**kw)
        def get_children(self) -> list[str]:
            return [iid for iid, _v, _t in self.rows]
        def delete(self, *args) -> None:
            if len(args) == 2:
                self.content = ""
            else:
                self.rows.clear()
        def insert(self, _parent, _idx, values=(), tags=()) -> str:
            self._counter += 1
            iid = f"r{self._counter}"
            self.rows.append((iid, tuple(values), tuple(tags)))
            return iid
        def item(self, iid: str, option: str | None = None):
            for row_iid, vals, _tags in self.rows:
                if row_iid == iid:
                    return vals if option == "values" else {"values": vals}
            return () if option == "values" else {"values": ()}
        def selection(self):
            return self._selected
        def selection_set(self, iid: str) -> None:
            self._selected = (iid,)
        def focus(self, iid: str | None = None):
            if iid is not None:
                self._focused = iid
            return self._focused
        def see(self, *_a) -> None:
            pass

    ctrl = FIMDashboard.__new__(FIMDashboard)
    ctrl.database = ui_db
    ctrl.backup_store = BackupStore(tmp_path / "backups")
    ctrl.preferences_path = tmp_path / "ui_settings.json"
    ctrl.preferences = AppPreferences(popup_alerts_enabled=popup_enabled, alert_cooldown_seconds=30.0)
    ctrl.alert_manager = AlertManager(cooldown_seconds=ctrl.preferences.alert_cooldown_seconds)
    ctrl.folder = FakeVar(str(watched.resolve()))
    ctrl.status = FakeVar("")
    ctrl._selection_mode = "folder"
    ctrl._selected_files = []
    ctrl._selection_display = str(watched.resolve())
    ctrl.monitor = None
    ctrl._closing = False
    ctrl._current_screen = "events"
    ctrl._event_rows = {}
    ctrl._baseline_rows_cache = []
    ctrl._last_files_comparison = None
    ctrl._last_files_findings = None
    ctrl._last_files_diff_count = None
    ctrl._local_monitor_failure_reported = False
    ctrl.background_status = FakeVar("Fon kuzatuvi: FAOL")
    ctrl.background_status_label = FakeTree()
    ctrl._background_was_active = True
    ctrl._background_stop_requested = False
    ctrl._background_failure_reported = False
    ctrl._background_start_requested_at = None
    ctrl._poll_after_id = None
    ctrl._pending_after_ids = set()
    ctrl._active_alert = None
    ctrl.event_search = FakeVar("")
    ctrl.risk_filter = FakeVar("Barcha darajalar")
    ctrl.table = FakeTree()
    ctrl.dashboard_events_table = FakeTree()
    ctrl.monitor_table = FakeTree()
    ctrl.event_inspector_title = FakeTree()
    ctrl.event_inspector_body = FakeTree()
    ctrl.metric_files = FakeTree()
    ctrl.metric_events = FakeTree()
    ctrl.metric_integrity = FakeTree()
    ctrl.metric_state = FakeTree()
    ctrl.mon_card_local = FakeTree()
    ctrl.mon_card_bg = FakeTree()
    ctrl.mon_card_debounce = FakeTree()
    ctrl.worker_log_text = FakeTree()
    ctrl.dashboard_layer_labels = {
        k: FakeTree()
        for k in ("baseline_hmac", "event_chain", "key_status", "baseline_root", "backup_count")
    }
    ctrl.root = SimpleNamespace(
        winfo_exists=lambda: True,
        tk=SimpleNamespace(splitlist=lambda val: tuple(val.split())),
    )

    scheduled: list[tuple[int, object]] = []
    ctrl._safe_after = lambda ms, cb: scheduled.append((ms, cb)) or f"after-{len(scheduled)}"

    alerts: list[tuple[str, str, str]] = []
    ctrl._show_alert = lambda title, message, severity: alerts.append((title, message, severity))

    info_dialogs: list[tuple[str, str]] = []
    monkeypatch.setattr(ui_app_mod, "background_worker_status", lambda: (True, 4242))
    monkeypatch.setattr(ui_app_mod, "WORKER_LOG", tmp_path / "worker.log")
    monkeypatch.setattr(
        ui_app_mod.messagebox,
        "showinfo",
        lambda title="", message="", **_kw: info_dialogs.append((str(title), str(message))),
    )
    monkeypatch.setattr(ui_app_mod.messagebox, "showwarning", lambda *_a, **_kw: None)
    monkeypatch.setattr(ui_app_mod.messagebox, "showerror", lambda *_a, **_kw: None)
    monkeypatch.setattr(ui_app_mod.messagebox, "askyesno", lambda *_a, **_kw: False)
    ctrl._test_info_dialogs = info_dialogs

    return ctrl, ui_db, bg_db, tracked, alerts, scheduled, ui_app_mod


def test_background_poll_displays_modified_event_and_preserves_selection(tmp_path: Path, monkeypatch) -> None:
    ctrl, ui_db, bg_db, tracked, alerts, scheduled, _mod = _make_background_ui_harness(tmp_path, monkeypatch)
    initial_id = ui_db.add_event("BASELINE_CREATED", str(tracked.resolve()), details="Etalon")
    ctrl._refresh_events()
    ctrl._update_metrics()
    ctrl._initialize_event_watermark()
    # Foydalanuvchi jadvalda dastlabki hodisani tanlab turgan holat
    first_iid = ctrl.table.get_children()[0]
    ctrl.table.selection_set(first_iid)

    bg_db.add_event(
        "MODIFIED",
        str(tracked.resolve()),
        old_sha256="a" * 64,
        new_sha256="b" * 64,
        details="Fon kuzatuvi o‘zgarishni aniqladi",
    )
    ctrl._poll_background_status()

    assert len(ctrl.table.rows) == 2
    assert any("o‘zgartirildi" in row[1][2].lower() and row[1][5] == str(tracked.resolve()) for row in ctrl.table.rows)
    assert any("o‘zgartirildi" in row[1][1].lower() for row in ctrl.dashboard_events_table.rows)
    assert any("o‘zgartirildi" in row[1][1].lower() for row in ctrl.monitor_table.rows)
    assert ctrl.metric_events.text == "2"
    # Tanlangan qator saqlangan bo'lishi kerak (xuddi o'sha event_id)
    selected_after = ctrl.table.selection()
    assert selected_after and int(ctrl.table.item(selected_after[0], "values")[0]) == initial_id
    assert len(alerts) == 1
    assert alerts[0][2] == "YUQORI"
    assert scheduled and scheduled[-1][0] == 3000


def test_background_poll_displays_deleted_and_created_events(tmp_path: Path, monkeypatch) -> None:
    ctrl, _ui_db, bg_db, tracked, _alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=False
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    extra = tracked.parent / "created.txt"
    bg_db.add_event("CREATED", str(extra), new_sha256="c" * 64, details="Yangi fayl")
    bg_db.add_event("DELETED", str(tracked.resolve()), old_sha256="a" * 64, details="O‘chirildi")

    ctrl._poll_background_status()
    labels = [row[1][2].lower() for row in ctrl.table.rows]
    assert any("yaratildi" in item for item in labels)
    assert any("o‘chirildi" in item for item in labels)
    assert ctrl.metric_events.text == "2"


def test_background_poll_coalesces_burst_events_without_data_loss_or_popup_flood(
    tmp_path: Path, monkeypatch
) -> None:
    ctrl, _ui_db, bg_db, tracked, alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    refresh_calls = 0
    orig_refresh = ctrl._refresh_events

    def counted_refresh() -> None:
        nonlocal refresh_calls
        refresh_calls += 1
        orig_refresh()

    ctrl._refresh_events = counted_refresh

    for idx in range(5):
        target = tracked.parent / f"burst_{idx}.txt"
        bg_db.add_event(
            "MODIFIED",
            str(target),
            old_sha256="1" * 64,
            new_sha256=f"{idx}" * 64,
            details=f"Ketma-ket hodisa {idx}",
        )
    bg_db.add_event(
        "SECURITY_ERROR",
        str(tracked.parent / "symlink_evil.txt"),
        details="Kritik xavf",
    )

    ctrl._poll_background_status()

    assert refresh_calls == 1
    assert len(ctrl.table.rows) == 6
    assert ctrl.metric_events.text == "6"
    assert len(alerts) == 1
    assert alerts[0][2] == "KRITIK"
    assert "6 ta muhim hodisa" in alerts[0][1]


def test_background_poll_no_duplicate_processing_and_idle_poll_skips_full_hmac_check(
    tmp_path: Path, monkeypatch
) -> None:
    ctrl, ui_db, bg_db, tracked, alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    verify_calls = 0
    orig_verify = ui_db._verify_event_integrity_connection

    def counted_verify(connection):
        nonlocal verify_calls
        verify_calls += 1
        return orig_verify(connection)

    monkeypatch.setattr(ui_db, "_verify_event_integrity_connection", counted_verify)

    # Hech qanday yangi yozuv yo'q paytda bir necha bor polling: to'liq HMAC tekshiruvi ishga tushmaydi
    for _ in range(4):
        ctrl._poll_background_status()
    assert verify_calls == 0
    assert alerts == []

    # Yangi hodisa yozilganda faqat bir marta tekshirilib, bir marta qayta ishlanadi
    bg_db.add_event("MODIFIED", str(tracked), old_sha256="a" * 64, new_sha256="b" * 64)
    ctrl._poll_background_status()
    assert len(alerts) == 1
    calls_after_event = verify_calls
    assert calls_after_event >= 1

    # Keyingi bo'sh sikllarda o'sha hodisa ikkinchi marta ogohlantirmaydi va to'liq jurnal tekshirilmaydi
    for _ in range(3):
        ctrl._poll_background_status()
    assert len(alerts) == 1
    assert verify_calls == calls_after_event


def test_startup_historical_events_do_not_trigger_popup_on_first_poll(tmp_path: Path, monkeypatch) -> None:
    ctrl, ui_db, _bg_db, tracked, alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    # Dastur ishga tushishidan oldin bazada turgan eski xavfli hodisa
    ui_db.add_event("MODIFIED", str(tracked), old_sha256="a" * 64, new_sha256="b" * 64, details="Eski yozuv")
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    ctrl._poll_background_status()
    assert len(ctrl.table.rows) == 1
    assert alerts == []


def test_background_poll_popup_alerts_disabled_updates_ui_without_popup(tmp_path: Path, monkeypatch) -> None:
    ctrl, _ui_db, bg_db, tracked, alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=False
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    bg_db.add_event("SECURITY_ERROR", str(tracked), details="Symlink urinish")
    ctrl._poll_background_status()

    assert len(ctrl.table.rows) == 1
    assert alerts == []


def test_background_poll_popup_enabled_respects_alert_manager_severity_and_cooldown(
    tmp_path: Path, monkeypatch
) -> None:
    ctrl, _ui_db, bg_db, tracked, alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    # PAST / O'RTA hodisalar popup chiqarmaydi
    bg_db.add_event("CREATED", str(tracked.parent / "note.txt"), new_sha256="c" * 64)
    bg_db.add_event("BACKGROUND_STARTED", str(tracked.parent))
    ctrl._poll_background_status()
    assert len(ctrl.table.rows) == 2
    assert alerts == []

    # YUQORI hodisa popup chiqaradi
    bg_db.add_event("DELETED", str(tracked), old_sha256="a" * 64)
    ctrl._poll_background_status()
    assert len(alerts) == 1
    assert alerts[0][2] == "YUQORI"

    # Cooldown ichida xuddi o'sha hodisa qaytarilsa popup takrorlanmaydi
    bg_db.add_event("DELETED", str(tracked), old_sha256="a" * 64)
    ctrl._poll_background_status()
    assert len(alerts) == 1


def test_local_monitor_on_event_and_ui_actions_avoid_duplicate_popups(tmp_path: Path, monkeypatch) -> None:
    from fim_app.core.monitor import FileMonitor

    ctrl, ui_db, bg_db, tracked, alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    delivered: list[dict] = []
    monitor = FileMonitor(
        tracked.parent,
        ui_db,
        callback=lambda payload: (delivered.append(payload), ctrl._on_event(payload)),
    )
    ctrl._refresh_all_views = ctrl._refresh_views_for_background_events
    monitor._record("MODIFIED", str(tracked), "d" * 64, "a" * 64, details="Oyna kuzatuvi")
    assert delivered and isinstance(delivered[0].get("id"), int)
    assert len(alerts) == 1

    # Keyingi fon polling o'sha hodisa uchun ikkinchi marta popup bermaydi
    ctrl._poll_background_status()
    assert len(alerts) == 1

    # Agar fon jarayoni hamda UI aralash hodisa yozsa, fon hodisasi tushib qolmaydi
    bg_db.add_event("DELETED", str(tracked), old_sha256="d" * 64)
    ctrl._record_ui_action("INFO", str(tracked.parent), "Foydalanuvchi harakati")
    ctrl._poll_background_status()
    assert len(alerts) == 2
    assert alerts[-1][0].lower().startswith("kuzatilayotgan fayl")
    monitor.stop()


def test_background_poll_continues_safely_when_worker_stops_or_is_off(tmp_path: Path, monkeypatch) -> None:
    ctrl, _ui_db, bg_db, tracked, alerts, scheduled, mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    monkeypatch.setattr(mod, "background_worker_status", lambda: (False, None))
    ctrl._background_stop_requested = True
    bg_db.add_event("BACKGROUND_STOPPED", str(tracked.parent), details="To‘xtatildi")

    ctrl._poll_background_status()
    assert "O‘CHIQ" in ctrl.background_status.get()
    assert any("fon kuzatuvi to‘xtatildi" in row[1][2].lower() for row in ctrl.table.rows)
    assert alerts == []
    assert scheduled and scheduled[-1][0] == 3000

    # Keyingi siklda ham polling ishlayveradi
    bg_db.add_event("DELETED", str(tracked), old_sha256="a" * 64)
    ctrl._poll_background_status()
    assert len(ctrl.table.rows) == 2
    assert len(alerts) == 1


def test_background_poll_rejects_untrusted_events_when_hmac_tampered(tmp_path: Path, monkeypatch) -> None:
    ctrl, ui_db, _bg_db, tracked, alerts, scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ui_db.add_event("CREATED", str(tracked), new_sha256="a" * 64, details="Ishonchli")
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    # Bazaga tashqaridan imzosiz/soxta hodisa qo'shish (tampering)
    with sqlite3.connect(ui_db.database_path) as conn:
        conn.execute(
            "INSERT INTO events(event_type, path, previous_hmac, event_hmac) VALUES('MODIFIED', 'tampered.txt', 'x', 'y')"
        )

    ctrl._poll_background_status()
    assert any(row[1][2] == "JURNAL XATOSI" for row in ctrl.table.rows)
    assert not any(row[1][5] == "tampered.txt" for row in ctrl.table.rows)
    assert ctrl.metric_integrity.text == "XATO"
    assert len(alerts) == 1
    assert alerts[0][2] == "KRITIK"
    assert scheduled and scheduled[-1][0] == 3000


def test_background_poll_handles_sqlite_busy_lock_and_recovers(tmp_path: Path, monkeypatch) -> None:
    ctrl, ui_db, bg_db, tracked, alerts, scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    bg_db.add_event("MODIFIED", str(tracked), old_sha256="a" * 64, new_sha256="e" * 64)

    orig_hint = ui_db.get_event_poll_hint
    busy = {"fail": True}

    def flaky_hint(*args, **kwargs):
        if busy["fail"]:
            raise sqlite3.OperationalError("database is locked")
        return orig_hint(*args, **kwargs)

    monkeypatch.setattr(ui_db, "get_event_poll_hint", flaky_hint)
    ctrl._poll_background_status()
    assert "band" in ctrl.status.get().lower()
    assert ctrl._event_rows == {}
    assert ctrl.table.rows[0][1][2] == "HODISA TOPILMADI"
    assert alerts == []
    assert len(scheduled) == 1

    # Qulf bo'shagach keyingi siklda o'sha hodisalar avtomatik yuklanadi
    busy["fail"] = False
    ctrl._poll_background_status()
    assert len(ctrl._event_rows) == 1
    assert len(ctrl.table.rows) == 1
    assert ctrl.table.rows[0][1][2] != "HODISA TOPILMADI"
    assert len(alerts) == 1
    assert len(scheduled) == 2


def test_background_poll_performs_no_actions_when_closing(tmp_path: Path, monkeypatch) -> None:
    ctrl, _ui_db, bg_db, tracked, alerts, scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    bg_db.add_event("DELETED", str(tracked), old_sha256="a" * 64)
    ctrl._closing = True
    ctrl._poll_background_status()

    assert ctrl._event_rows == {}
    assert ctrl.table.rows[0][1][2] == "HODISA TOPILMADI"
    assert alerts == []
    assert scheduled == []


def test_background_poll_preserves_screen_filters_and_avoids_duplicate_timers_and_full_redraw(
    tmp_path: Path, monkeypatch
) -> None:
    ctrl, _ui_db, bg_db, tracked, _alerts, scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=False
    )
    ctrl._current_screen = "security"
    ctrl.event_search.set("muhim")
    ctrl.risk_filter.set("YUQORI")
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    cancelled: list[str] = []
    ctrl.root.after_cancel = lambda aid: cancelled.append(aid)
    ctrl._poll_after_id = "stale-poll-id"
    ctrl._pending_after_ids.add("stale-poll-id")

    unexpected_calls: list[str] = []
    ctrl._refresh_files_page = lambda *_a, **_kw: unexpected_calls.append("files")
    ctrl._refresh_security_page = lambda *_a, **_kw: unexpected_calls.append("security")
    ctrl._refresh_backup_page = lambda *_a, **_kw: unexpected_calls.append("backup")
    ctrl._refresh_settings_page = lambda *_a, **_kw: unexpected_calls.append("settings")
    ctrl._refresh_reports_page = lambda *_a, **_kw: unexpected_calls.append("reports")

    other = tracked.parent / "muhim_hujjat.txt"
    bg_db.add_event("MODIFIED", str(other), old_sha256="1" * 64, new_sha256="2" * 64)
    ctrl._poll_background_status()

    assert ctrl._current_screen == "security"
    assert ctrl.event_search.get() == "muhim"
    assert ctrl.risk_filter.get() == "YUQORI"
    assert unexpected_calls == []
    assert any(row[1][5] == str(other) for row in ctrl.table.rows)
    assert cancelled == ["stale-poll-id"]
    assert "stale-poll-id" not in ctrl._pending_after_ids
    assert scheduled and scheduled[-1][0] == 3000


def test_worker_thread_monitor_dispatches_through_safe_after_and_scan_done_dedup(
    tmp_path: Path, monkeypatch
) -> None:
    import threading
    from fim_app.core.monitor import FileMonitor

    ctrl, ui_db, _bg_db, tracked, alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch, popup_enabled=True
    )
    ctrl._refresh_all_views = ctrl._refresh_views_for_background_events
    ctrl._refresh_events()
    ctrl._initialize_event_watermark()

    scan_event_id = ui_db.add_event("BASELINE_CREATED", str(tracked.parent), details="Etalon")
    ctrl._scan_done(1, 0, None, scan_event_id)
    assert ctrl._last_seen_event_id == scan_event_id
    assert len(ctrl._test_info_dialogs) == 1
    assert "yakunlandi" in ctrl._test_info_dialogs[0][0].lower()

    marshaled: list[tuple[int, object, int]] = []
    done = threading.Event()
    main_tid = threading.get_ident()

    def record_after(delay_ms: int, cb) -> str:
        marshaled.append((delay_ms, cb, threading.get_ident()))
        done.set()
        return "after-ui"

    ctrl._safe_after = record_after
    monitor = FileMonitor(
        tracked.parent,
        ui_db,
        callback=lambda event: ctrl._safe_after(0, lambda ev=event: ctrl._on_event(ev)),
    )

    worker = threading.Thread(
        target=lambda: monitor._record("MODIFIED", str(tracked), "f" * 64, "a" * 64, details="Ishchi oqim"),
        daemon=True,
    )
    worker.start()
    assert done.wait(3)
    worker.join(timeout=3)

    # Callback worker thread'dan darhol UI popup chizmaydi, balki _safe_after(0, ...) orqali navbatga qo'yiladi
    assert len(marshaled) == 1
    assert marshaled[0][0] == 0
    assert marshaled[0][2] != main_tid
    assert alerts == []

    # Asosiy UI oqimida callback bajariladi va keyingi pollingda takrorlanmaydi
    marshaled[0][1]()
    assert len(alerts) == 1
    ctrl._poll_background_status()
    assert len(alerts) == 1
    monitor.stop()


def test_worker_logger_uses_rotation_and_tail_reads_bound_large_logs(
    tmp_path: Path, monkeypatch
) -> None:
    import logging
    from logging.handlers import RotatingFileHandler

    log_path = tmp_path / "worker.log"
    monkeypatch.setattr(background, "APP_DATA_DIR", tmp_path)
    monkeypatch.setattr(background, "WORKER_LOG", log_path)

    worker_logger = logging.getLogger("fim.worker")
    old_handlers = list(worker_logger.handlers)
    worker_logger.handlers.clear()
    try:
        configured = background._worker_logger()
        assert len(configured.handlers) == 1
        handler = configured.handlers[0]
        assert isinstance(handler, RotatingFileHandler)
        assert handler.maxBytes == 2 * 1024 * 1024
        assert handler.backupCount == 3
    finally:
        for h in list(worker_logger.handlers):
            h.close()
        worker_logger.handlers.clear()
        worker_logger.handlers.extend(old_handlers)

    filler = "2026-01-01 00:00:00 | INFO | Oddiy fon qaydi\n" * 8000  # ~360 KiB > 256 KiB tail window
    log_path.write_text(
        filler + "2026-01-01 00:01:00 | ERROR | Oxirgi xavfsizlik xatosi\n",
        encoding="utf-8",
    )
    tail_lines = background._read_tail_lines(log_path, max_bytes=4096)
    assert len(tail_lines) < 200
    assert background.last_worker_error_line() == "Oxirgi xavfsizlik xatosi"


def test_refresh_events_and_monitor_feed_preserve_scroll_yview(
    tmp_path: Path, monkeypatch
) -> None:
    ctrl, ui_db, _bg_db, tracked, _alerts, _scheduled, _mod = _make_background_ui_harness(
        tmp_path, monkeypatch
    )
    ui_db.add_event("BASELINE_CREATED", str(tracked.resolve()), details="Etalon")
    ui_db.add_event("MODIFIED", str(tracked.resolve()), old_sha256="1" * 64, new_sha256="2" * 64)

    table_scroll_calls: list[float] = []
    monitor_scroll_calls: list[float] = []

    ctrl.table.yview = lambda: (0.42, 0.92)
    ctrl.table.yview_moveto = lambda fraction: table_scroll_calls.append(fraction)
    ctrl.monitor_table.yview = lambda: (0.35, 0.85)
    ctrl.monitor_table.yview_moveto = lambda fraction: monitor_scroll_calls.append(fraction)

    ctrl._refresh_events()
    assert table_scroll_calls == [0.42]
    assert monitor_scroll_calls == [0.35]

    ctrl._refresh_monitor_feed()
    assert monitor_scroll_calls == [0.35, 0.35]


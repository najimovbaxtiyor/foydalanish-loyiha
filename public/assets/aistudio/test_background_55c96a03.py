from pathlib import Path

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


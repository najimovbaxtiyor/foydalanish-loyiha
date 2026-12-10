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

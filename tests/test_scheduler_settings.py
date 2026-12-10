import os
from pathlib import Path
from types import SimpleNamespace

from fim_app.config import settings
from fim_app.security import baseline, scheduler


def test_settings_uses_integrex_appdata_dir(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert settings._data_home() == tmp_path / "Integrex"
    assert settings.legacy_data_home() == tmp_path / "FIM"
    assert baseline.default_key_path() == tmp_path / "Integrex" / "security.key.dpapi"


def test_scheduler_uses_schtasks_exe_and_fon_kuzatuvi_flag(monkeypatch, tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    calls = []

    class FakeResult:
        returncode = 0
        stderr = ""
        stdout = ""

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return FakeResult()

    fake_os = SimpleNamespace(
        name="nt",
        path=os.path,
        fspath=os.fspath,
        environ=os.environ,
    )
    monkeypatch.setattr(scheduler, "os", fake_os)
    monkeypatch.setattr(scheduler.subprocess, "run", fake_run)
    ok, _message = scheduler.install_logon_task(watched)
    assert ok
    assert calls[0][0] == "schtasks.exe"
    assert calls[1][0] == "schtasks.exe"
    tr_index = calls[1].index("/TR") + 1
    action = calls[1][tr_index]
    assert "--fon-kuzatuvi" in action
    assert "--worker" not in action
    assert str((Path(scheduler.__file__).resolve().parents[3] / "run.py")) in action

    calls.clear()
    ok_remove, _msg_remove = scheduler.remove_logon_task()
    assert ok_remove
    assert all(cmd[0] == "schtasks.exe" for cmd in calls)

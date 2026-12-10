"""Integrex (FIM) foydalanuvchi interfeysi va kuzatuv sozlamalarini xavfsiz saqlash."""
from __future__ import annotations

import json
import math
import os
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from fim_app.config.settings import _data_home
from fim_app.core.hash_engine import has_reparse_component
from fim_app.security.baseline import _restrict_acl


@dataclass
class AppPreferences:
    debounce_seconds: float = 0.5
    alert_cooldown_seconds: float = 30.0
    event_display_limit: int = 150
    scan_chunk_size_kb: int = 1024
    popup_alerts_enabled: bool = True

    def normalized(self) -> "AppPreferences":
        raw_debounce = float(self.debounce_seconds)
        raw_cooldown = float(self.alert_cooldown_seconds)
        if not math.isfinite(raw_debounce) or not math.isfinite(raw_cooldown):
            raise ValueError("Kuzatuv va ogohlantirish vaqtlari chekli son bo‘lishi kerak.")
        debounce = min(max(raw_debounce, 0.1), 10.0)
        cooldown = min(max(raw_cooldown, 0.0), 3600.0)
        limit = min(max(int(self.event_display_limit), 50), 2000)
        chunk_kb = min(max(int(self.scan_chunk_size_kb), 64), 8192)
        return AppPreferences(
            debounce_seconds=round(debounce, 2),
            alert_cooldown_seconds=round(cooldown, 1),
            event_display_limit=limit,
            scan_chunk_size_kb=chunk_kb,
            popup_alerts_enabled=bool(self.popup_alerts_enabled),
        )


def default_preferences_path() -> Path:
    return _data_home() / "ui_settings.json"


def _reject_nonfinite_json_constant(token: str) -> None:
    raise ValueError(f"JSON faylida yaroqsiz son qiymati: {token}")


def load_preferences(path: str | Path | None = None) -> AppPreferences:
    target = Path(os.path.abspath(os.path.expanduser(os.fspath(path or default_preferences_path()))))
    if not target.is_file() or has_reparse_component(target):
        return AppPreferences()
    try:
        raw = json.loads(
            target.read_text(encoding="utf-8"),
            parse_constant=_reject_nonfinite_json_constant,
        )
        if not isinstance(raw, dict):
            return AppPreferences()
        return AppPreferences(
            debounce_seconds=float(raw.get("debounce_seconds", 0.5)),
            alert_cooldown_seconds=float(raw.get("alert_cooldown_seconds", 30.0)),
            event_display_limit=int(raw.get("event_display_limit", 150)),
            scan_chunk_size_kb=int(raw.get("scan_chunk_size_kb", 1024)),
            popup_alerts_enabled=bool(raw.get("popup_alerts_enabled", True)),
        ).normalized()
    except (OSError, ValueError, TypeError, OverflowError):
        return AppPreferences()


def save_preferences(preferences: AppPreferences, path: str | Path | None = None) -> AppPreferences:
    clean = preferences.normalized()
    target = Path(os.path.abspath(os.path.expanduser(os.fspath(path or default_preferences_path()))))
    if has_reparse_component(target.parent) or (target.exists() and has_reparse_component(target)):
        raise PermissionError("Sozlamalar fayli yoki katalogi ramziy havola bo‘lishi mumkin emas.")
    target.parent.mkdir(parents=True, exist_ok=True)
    _restrict_acl(target.parent)
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            json.dump(
                asdict(clean),
                stream,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
            stream.flush()
            os.fsync(stream.fileno())
        _restrict_acl(temp)
        os.replace(temp, target)
        _restrict_acl(target)
        return clean
    finally:
        temp.unlink(missing_ok=True)

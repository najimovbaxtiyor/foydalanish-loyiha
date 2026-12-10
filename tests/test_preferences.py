"""AppPreferences saqlash, yuklash va xavfsizlik cheklovlari testlari."""
from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fim_app.config.preferences import (  # noqa: E402
    AppPreferences,
    default_preferences_path,
    load_preferences,
    save_preferences,
)


class PreferencesTests(unittest.TestCase):
    def test_defaults_and_normalization_clamp_extremes(self) -> None:
        defaults = AppPreferences()
        self.assertEqual(defaults.debounce_seconds, 0.5)
        self.assertEqual(defaults.alert_cooldown_seconds, 30.0)
        self.assertEqual(defaults.event_display_limit, 150)
        self.assertEqual(defaults.scan_chunk_size_kb, 1024)
        self.assertTrue(defaults.popup_alerts_enabled)

        clamped = AppPreferences(
            debounce_seconds=0.001,
            alert_cooldown_seconds=99999.0,
            event_display_limit=5,
            scan_chunk_size_kb=999999,
            popup_alerts_enabled=False,
        ).normalized()
        self.assertEqual(clamped.debounce_seconds, 0.1)
        self.assertEqual(clamped.alert_cooldown_seconds, 3600.0)
        self.assertEqual(clamped.event_display_limit, 50)
        self.assertEqual(clamped.scan_chunk_size_kb, 8192)
        self.assertFalse(clamped.popup_alerts_enabled)

    def test_save_and_load_roundtrip(self) -> None:
        with tempfile_dir() as tmp:
            target = tmp / "ui_settings.json"
            prefs = AppPreferences(
                debounce_seconds=1.25,
                alert_cooldown_seconds=60.0,
                event_display_limit=300,
                scan_chunk_size_kb=2048,
                popup_alerts_enabled=False,
            )
            saved = save_preferences(prefs, target)
            self.assertEqual(saved.debounce_seconds, 1.25)
            loaded = load_preferences(target)
            self.assertEqual(loaded, saved)

    def test_load_returns_defaults_on_missing_or_corrupted_json(self) -> None:
        with tempfile_dir() as tmp:
            missing = tmp / "missing.json"
            self.assertEqual(load_preferences(missing), AppPreferences())

            corrupt = tmp / "corrupt.json"
            corrupt.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(load_preferences(corrupt), AppPreferences())

            not_dict = tmp / "list.json"
            not_dict.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
            self.assertEqual(load_preferences(not_dict), AppPreferences())

    def test_symlink_preferences_file_is_rejected(self) -> None:
        with tempfile_dir() as tmp:
            real_file = tmp / "real.json"
            real_file.write_text(json.dumps({"debounce_seconds": 4.0}), encoding="utf-8")
            link_file = tmp / "link.json"
            try:
                os.symlink(real_file, link_file)
            except (OSError, NotImplementedError):
                pytest.skip("Symlink yaratish uchun ruxsat mavjud emas")
            self.assertEqual(load_preferences(link_file), AppPreferences())
            with self.assertRaises(PermissionError):
                save_preferences(AppPreferences(), link_file)

    def test_default_preferences_path_lives_under_data_home(self) -> None:
        fake_home = Path("/tmp/integrex-test-home") if os.name != "nt" else Path("C:/Temp/IntegrexTest")
        with mock.patch("fim_app.config.preferences._data_home", return_value=fake_home):
            self.assertEqual(default_preferences_path(), fake_home / "ui_settings.json")

    def test_nonfinite_values_are_rejected_and_corrupt_nan_json_falls_back(self) -> None:
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                AppPreferences(debounce_seconds=bad_val).normalized()
            with self.assertRaises(ValueError):
                AppPreferences(alert_cooldown_seconds=bad_val).normalized()

        with tempfile_dir() as tmp:
            target = tmp / "ui_settings.json"
            with self.assertRaises(ValueError):
                save_preferences(AppPreferences(debounce_seconds=float("nan")), target)
            self.assertFalse(target.exists())

            target.write_text('{"debounce_seconds": NaN, "alert_cooldown_seconds": 30.0}', encoding="utf-8")
            self.assertEqual(load_preferences(target), AppPreferences())


class _TempDir:
    def __init__(self) -> None:
        import tempfile
        self._dir = tempfile.TemporaryDirectory()

    def __enter__(self) -> Path:
        return Path(self._dir.name)

    def __exit__(self, *args) -> None:
        self._dir.cleanup()


def tempfile_dir() -> _TempDir:
    return _TempDir()


if __name__ == "__main__":
    unittest.main()

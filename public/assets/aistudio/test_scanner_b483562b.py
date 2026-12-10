from pathlib import Path
import pytest

from fim_app.core import scanner


def test_detailed_scan_reports_unreadable_files(tmp_path: Path, monkeypatch) -> None:
    good = tmp_path / "good.txt"
    bad = tmp_path / "bad.txt"
    good.write_text("readable", encoding="utf-8")
    bad.write_text("unreadable", encoding="utf-8")
    real_hash = scanner.calculate_sha256

    def fake_hash(path):
        if Path(path).name == "bad.txt":
            raise PermissionError("test access denied")
        return real_hash(path)

    monkeypatch.setattr(scanner, "calculate_sha256", fake_hash)
    hashes, errors = scanner.scan_directory_detailed(tmp_path)
    assert str(good.resolve()) in hashes
    assert str(bad.resolve()) not in hashes
    assert len(errors) == 1
    assert errors[0].path == str(bad)


def test_scan_retries_when_file_changes_during_hash(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "changing.txt"
    target.write_text("first", encoding="utf-8")
    real_hash = scanner.calculate_sha256
    calls = {"count": 0}

    def changing_hash(path):
        calls["count"] += 1
        digest = real_hash(path)
        if calls["count"] == 1:
            target.write_text("second-content", encoding="utf-8")
        return digest

    monkeypatch.setattr(scanner, "calculate_sha256", changing_hash)
    hashes, errors = scanner.scan_directory_detailed(tmp_path)
    assert not errors
    assert calls["count"] >= 2
    assert hashes[str(target.resolve())] == real_hash(target)



def test_scanner_skips_symlink_directory_by_default(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    target = outside / "secret.txt"
    target.write_text("not monitored", encoding="utf-8")
    link = root / "linked"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Directory symlinks are not available on this platform")
    results, errors = scanner.scan_directory_detailed(root)
    assert str(target.resolve()) not in results
    assert not errors



def test_scanner_reports_reparse_inspection_errors(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "root"
    blocked = root / "blocked"
    root.mkdir()
    blocked.mkdir()
    real_lstat = Path.lstat

    def failing_lstat(path):
        if path == blocked:
            raise PermissionError("cannot inspect directory attributes")
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", failing_lstat)
    hashes, errors = scanner.scan_directory_detailed(root)
    assert not hashes
    assert any(item.path == str(blocked) for item in errors)

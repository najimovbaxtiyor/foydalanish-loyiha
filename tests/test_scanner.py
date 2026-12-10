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
    assert any(err.path == str(link) and err.is_security_error for err in errors)


def test_scanner_reports_file_symlink_and_reparse_errors_without_hashing(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("secret", encoding="utf-8")
    normal = root / "normal.txt"
    normal.write_text("ok", encoding="utf-8")

    file_link = root / "file_link.txt"
    try:
        file_link.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")

    results, errors = scanner.scan_directory_detailed(root)
    assert str(normal.resolve()) in results
    assert str(file_link) not in results
    assert str(secret.resolve()) not in results
    assert any(err.path == str(file_link) and err.is_security_error for err in errors)

    # Reparse attribute (0x400) simulyatsiyasi
    reparse_file = root / "reparse_like.txt"
    reparse_file.write_text("rep", encoding="utf-8")
    real_lstat = Path.lstat

    def fake_lstat(self: Path):
        info = real_lstat(self)
        if self == reparse_file:
            return type("FakeStat", (), {
                "st_mode": info.st_mode,
                "st_file_attributes": 0x400,
            })()
        return info

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    results2, errors2 = scanner.scan_directory_detailed(root)
    assert str(reparse_file.resolve()) not in results2
    assert any(err.path == str(reparse_file) and err.is_security_error for err in errors2)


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


def test_scanner_supports_custom_chunk_size_and_unicode_paths(tmp_path: Path) -> None:
    root = tmp_path / "O‘zbekcha jild"
    root.mkdir()
    sample = root / "katta_fayl_№1.bin"
    payload = b"integrex-chunk-test-" * 20000
    sample.write_bytes(payload)

    hashes_default, errors_default = scanner.scan_directory_detailed(root)
    hashes_custom, errors_custom = scanner.scan_directory_detailed(root, chunk_size=64 * 1024)
    assert not errors_default
    assert not errors_custom
    assert hashes_default == hashes_custom
    assert hashes_custom[str(sample.resolve())] == scanner.calculate_sha256(sample, chunk_size=64 * 1024)

    with pytest.raises(ValueError):
        scanner.scan_directory_detailed(root, chunk_size=0)

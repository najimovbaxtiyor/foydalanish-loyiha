from pathlib import Path
import hashlib
import pytest

from fim_app.core.hash_engine import calculate_sha256


def test_sha256_matches_standard_library(tmp_path: Path) -> None:
    target = tmp_path / "sample.bin"
    payload = b"FIM integrity test" * 1000
    target.write_bytes(payload)
    assert calculate_sha256(target) == hashlib.sha256(payload).hexdigest()


def test_sha256_rejects_invalid_chunk_size(tmp_path: Path) -> None:
    target = tmp_path / "sample.txt"
    target.write_text("abc", encoding="utf-8")
    with pytest.raises(ValueError):
        calculate_sha256(target, 0)



def test_sha256_rejects_symlink_when_platform_supports_nofollow(tmp_path: Path) -> None:
    import os

    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("Platform does not expose O_NOFOLLOW")
    target = tmp_path / "target.txt"
    target.write_text("protected", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        calculate_sha256(link)

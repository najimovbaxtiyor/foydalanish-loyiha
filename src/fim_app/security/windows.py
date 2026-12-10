"""Windows administrator huquqi va himoyalangan kataloglarni tekşiriş."""
from __future__ import annotations

import ctypes
import os
import platform
import stat
from pathlib import Path

from fim_app.core.hash_engine import has_reparse_component


def is_windows_admin() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def is_protected_path(directory: str | Path) -> bool:
    if platform.system() != "Windows":
        return False
    expanded = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    try:
        target = expanded.resolve()
    except OSError:
        target = expanded
    roots = [os.environ.get("WINDIR"), os.environ.get("ProgramFiles"),
             os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramData")]
    for value in roots:
        if not value:
            continue
        try:
            root = Path(value).resolve()
            if os.path.commonpath((str(target).casefold(), str(root).casefold())) == str(root).casefold():
                return True
        except (OSError, ValueError):
            continue
    return False


def check_directory_access(directory: str | Path) -> tuple[bool, str | None]:
    path = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if not path.exists():
        return False, f"Jild topilmadi: {path}"
    if not path.is_dir():
        return False, f"Körsatilgan manzil jild emas: {path}"
    if has_reparse_component(path):
        return False, (
            "Jild yoki unga olib boruvçi yöllardan birida ramziy havola yoki maxsus yönaltiriş mavjud. "
            "Xavfsiz kuzatuv uçun oddiy jild tanlang."
        )

    # Link/junction ichiga kirmaymiz; kirish xatosi bo'lsa qisman ruxsat bermaymiz.
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(info.st_mode) or (
                            getattr(info, "st_file_attributes", 0) & 0x400
                        ):
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            stack.append(Path(entry.path))
                    except OSError as exc:
                        return False, (
                            f"Içki fayl yoki jild ruxsatini tekşirişda xatolik "
                            f"({entry.path}): {exc}"
                        )
        except PermissionError:
            return False, f"Içki jildga kiriş ruxsati yetarli emas: {current}"
        except OSError as exc:
            return False, f"Jildni öqişda xatolik ({current}): {exc}"
    return True, None


def check_targets_access(targets, *, allow_missing: bool = False) -> tuple[bool, str | None]:
    items = list(targets)
    if not items:
        return False, "Birorta ham fayl tanlanmagan."
    for raw in items:
        path = Path(os.path.abspath(os.path.expanduser(os.fspath(raw))))
        if has_reparse_component(path):
            return False, (
                f"Tanlangan fayl yoki uning ota jildida ramziy havola yoki maxsus yönaltiriş mavjud: {path}"
            )
        if not path.exists():
            if allow_missing:
                continue  # Monitoring must still report deletion of a trusted file.
            return False, f"Fayl topilmadi: {path}"
        if not path.is_file():
            return False, f"Körsatilgan manzil oddiy fayl emas: {path}"
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
            os.close(fd)
        except PermissionError:
            return False, f"Faylni öqişga kiriş ruxsati yetarli emas: {path}"
        except OSError as exc:
            return False, f"Faylni öqişda xatolik ({path}): {exc}"
    return True, None


def protected_path_warning(directory: str | Path) -> str | None:
    if is_protected_path(directory) and not is_windows_admin():
        return ("Tanlangan manzil Windows himoyalangan jildiga kiradi. "
                "Töliq tekşiriş va kuzatuv uçun FIM dasturini "
                "administrator sifatida işga tuşiring. Amal bajarilmadi.")
    return None

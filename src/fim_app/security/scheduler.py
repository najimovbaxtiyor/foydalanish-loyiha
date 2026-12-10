"""Windows Task Scheduler orqali tizimga kirishda worker'ni ishga tushirish."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from fim_app.core.hash_engine import has_reparse_component

TASK_NAME = "FIM Fon Kuzatuvi"
LEGACY_TASK_NAME = "FIM Background Monitor"


def _validated_directory(directory: str | Path) -> Path:
    path = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if not path.is_dir():
        raise NotADirectoryError(f"Kuzatiladigan jild topilmadi: {path}")
    if has_reparse_component(path):
        raise PermissionError("Ramziy havola, ulanish jildi yoki maxsus yo‘naltirilgan jildni avtomatik kuzatish xavfsizlik sababli taqiqlangan.")
    return path


def install_logon_task(directory: str | Path) -> tuple[bool, str]:
    """Joriy foydalanuvchi tizimga kirganda FIM worker'ini ishga tushiradi."""
    if os.name != "nt":
        return False, "Windows vazifalar rejalashtirgichi bilan bog‘lanish faqat Windows tizimida mavjud."
    try:
        if str(directory) == "@tanlangan-fayllar":
            target_arg = "@tanlangan-fayllar"
        else:
            target_arg = str(_validated_directory(directory))
        project_root = Path(__file__).resolve().parents[3]
        entry = project_root / "run.py"
        if getattr(sys, "frozen", False):
            action = f'"{sys.executable}" --fon-kuzatuvi "{target_arg}"'
        else:
            python = Path(sys.executable)
            pythonw = python.with_name("pythonw.exe")
            executable = pythonw if pythonw.exists() else python
            action = f'"{executable}" "{entry}" --fon-kuzatuvi "{target_arg}"'
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        # Avvalgi inglizcha nomdagi vazifa qolib ketmasligi uchun uni yangisini
        # yaratishdan oldin imkon qadar olib tashlaymiz.
        subprocess.run(
            ["schtasks.exe", "/Delete", "/TN", LEGACY_TASK_NAME, "/F"],
            capture_output=True, text=True, check=False, timeout=30,
            creationflags=flags,
        )
        result = subprocess.run(
            ["schtasks.exe", "/Create", "/TN", TASK_NAME, "/SC", "ONLOGON",
             "/TR", action, "/RL", "LIMITED", "/F"],
            capture_output=True, text=True, check=False, timeout=30,
            creationflags=flags,
        )
    except subprocess.TimeoutExpired:
        return False, "Windows vazifalar rejalashtirgichi 30 soniyada javob bermadi; vazifa holatini tekshiring."
    except (OSError, ValueError) as exc:
        return False, f"Avtomatik boshlashni sozlab bo‘lmadi: {exc}"
    if result.returncode:
        return False, result.stderr.strip() or result.stdout.strip() or "Vazifa yaratilmadi."
    return True, "Windows tizimiga kirilganda FIM fon kuzatuvini boshlaydigan vazifa yaratildi."


def remove_logon_task() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows vazifalar rejalashtirgichi bilan bog‘lanish faqat Windows tizimida mavjud."
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        results = []
        for task_name in (TASK_NAME, LEGACY_TASK_NAME):
            results.append(subprocess.run(
                ["schtasks.exe", "/Delete", "/TN", task_name, "/F"],
                capture_output=True, text=True, check=False, timeout=30,
                creationflags=flags,
            ))
    except subprocess.TimeoutExpired:
        return False, "Windows vazifalar rejalashtirgichi 30 soniyada javob bermadi; vazifa holatini tekshiring."
    except OSError as exc:
        return False, f"Avtomatik boshlash vazifasini o‘chirib bo‘lmadi: {exc}"
    if all(result.returncode for result in results):
        return False, "Avtomatik boshlash vazifasi topilmadi yoki o‘chirilmadi."
    return True, "Avtomatik boshlash vazifasi o‘chirildi."

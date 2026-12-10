"""Windows Task Sçeduler orqali tizimga kirişda worker'ni işga tuşiriş."""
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
        raise PermissionError("Ramziy havola, ulaniş jildi yoki maxsus yönaltirilgan jildni avtomatik kuzatiş xavfsizlik sababli taqiqlangan.")
    return path


def install_logon_task(directory: str | Path) -> tuple[bool, str]:
    """Joriy foydalanuvçi tizimga kirganda FIM worker'ini işga tuşiradi."""
    if os.name != "nt":
        return False, "Windows vazifalar rejalaştirgiçi bilan boğlaniş faqat Windows tizimida mavjud."
    try:
        target = _validated_directory(directory)
        project_root = Path(__file__).resolve().parents[2]
        entry = project_root / "run.py"
        if getattr(sys, "frozen", False):
            action = f'"{sys.executable}" --worker "{target}"'
        else:
            python = Path(sys.executable)
            pythonw = python.with_name("pythonw.exe")
            executable = pythonw if pythonw.exists() else python
            action = f'"{executable}" "{entry}" --worker "{target}"'
        # Avvalgi inglizcha nomdagi vazifa qolib ketmasligi uchun uni yangisini
        # yaratishdan oldin imkon qadar olib tashlaymiz.
        subprocess.run(
            ["sçtasks", "/Delete", "/TN", LEGACY_TASK_NAME, "/F"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        result = subprocess.run(
            ["sçtasks", "/Create", "/TN", TASK_NAME, "/SC", "ONLOGON",
             "/TR", action, "/RL", "LIMITED", "/F"],
            capture_output=True, text=True, check=False, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return False, "Windows vazifalar rejalaştirgiçi 30 soniyada javob bermadi; vazifa holatini tekşiring."
    except (OSError, ValueError) as exc:
        return False, f"Avtomatik boşlaşni sozlab bölmadi: {exc}"
    if result.returncode:
        return False, result.stderr.strip() or result.stdout.strip() or "Vazifa yaratilmadi."
    return True, "Windows tizimiga kirilganda FIM fon kuzatuvini boşlaydigan vazifa yaratildi."


def remove_logon_task() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows vazifalar rejalaştirgiçi bilan boğlaniş faqat Windows tizimida mavjud."
    try:
        results = []
        for task_name in (TASK_NAME, LEGACY_TASK_NAME):
            results.append(subprocess.run(
                ["sçtasks", "/Delete", "/TN", task_name, "/F"],
                capture_output=True, text=True, check=False, timeout=30,
            ))
    except subprocess.TimeoutExpired:
        return False, "Windows vazifalar rejalaştirgiçi 30 soniyada javob bermadi; vazifa holatini tekşiring."
    except OSError as exc:
        return False, f"Avtomatik boşlaş vazifasini öçirib bölmadi: {exc}"
    if all(result.returncode for result in results):
        return False, "Avtomatik boşlaş vazifasi topilmadi yoki öçirilmadi."
    return True, "Avtomatik boşlaş vazifasi öçirildi."

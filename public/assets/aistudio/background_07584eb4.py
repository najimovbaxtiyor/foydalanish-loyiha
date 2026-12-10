"""Dastur oynasidan mustaqil işlaydigan fon kuzatuvi."""
from __future__ import annotations

import ctypes
import getpass
import logging
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from fim_app.config.settings import APP_DATA_DIR, DATABASE_PATH
from fim_app.core.hash_engine import has_reparse_component
from fim_app.core.monitor import FileMonitor
from fim_app.security.baseline import _restrict_acl
from fim_app.storage.database import Database

STOP_FILE = APP_DATA_DIR / "worker.stop"
PID_FILE = APP_DATA_DIR / "worker.pid"
WORKER_LOG = APP_DATA_DIR / "worker.log"
_WORKER_MUTEX_HANDLE = None


def _validate_control_path(path: Path) -> None:
    """Fon jarayonini boşqariş fayllari havola orqali boşqa manzilga yönaltirilmasin."""
    if has_reparse_component(path):
        raise PermissionError(
            f"Fon jarayonini boşqariş yölida ramziy havola yoki maxsus yönaltiriş mavjud: {path}"
        )


def _acquire_worker_mutex() -> bool:
    """Bir foydalanuvçi sessiyasida faqat bitta fon jarayoniga ruxsat beradi."""
    global _WORKER_MUTEX_HANDLE
    if os.name != "nt":
        return False
    ctypes.set_last_error(0)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool
    handle = kernel32.CreateMutexW(None, True, "Local\\FOYDALANISH_LOYIHA_FIM_WORKER")
    if not handle:
        raise OSError(ctypes.get_last_error(), "FIM fon jarayoni uçun qulf yaratilmadi")
    if ctypes.get_last_error() == 183:
        kernel32.CloseHandle(handle)
        return False
    _WORKER_MUTEX_HANDLE = handle
    return True


def _worker_mutex_is_active() -> bool:
    """Haqiqiy fon jarayoni qulfini tekşiradi."""
    if os.name != "nt":
        return False
    ctypes.set_last_error(0)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool
    handle = kernel32.CreateMutexW(None, False, "Local\\FOYDALANISH_LOYIHA_FIM_WORKER")
    if not handle:
        raise OSError(ctypes.get_last_error(), "FIM fon jarayoni qulfini tekşirib bölmadi")
    already_exists = ctypes.get_last_error() == 183
    kernel32.CloseHandle(handle)
    return already_exists


def background_worker_status() -> tuple[bool, int | None]:
    """Fon jarayoni haqiqatan işlayotganini nomlangan qulf orqali tekşiradi."""
    if os.name != "nt":
        return False, None
    active = _worker_mutex_is_active()
    if not active:
        return False, None
    pid = _read_worker_pid()
    if pid is not None and not _pid_is_running(pid):
        return False, None
    return True, pid


def _read_worker_pid() -> int | None:
    """Jarayon raqami faylini xavfsiz öqiydi."""
    try:
        _validate_control_path(PID_FILE)
        pid = int(PID_FILE.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    return pid if pid > 0 else None


def _worker_logger() -> logging.Logger:
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    _validate_control_path(WORKER_LOG)
    logger = logging.getLogger("fim.worker")
    if not logger.handlers:
        handler = logging.FileHandler(WORKER_LOG, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        logger.addHandler(handler)
        _restrict_acl(WORKER_LOG)
        logger.setLevel(logging.INFO)
    return logger


def _pid_is_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


@contextmanager
def _worker_control_lock():
    """Işga tuşiriş va töxtatiş buyruqlarini jarayonlararo qulf bilan ketma-ket bajaradi."""
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = APP_DATA_DIR / "worker.control.lock"
    _validate_control_path(lock_path)
    with lock_path.open("a+b") as lock_file:
        lock_file.seek(0, os.SEEK_END)
        if lock_file.tell() == 0:
            lock_file.write(b"x")
            lock_file.flush()
        lock_file.seek(0)
        if os.name == "nt":
            import msvcrt
            acquired = False
            for _ in range(200):
                try:
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    acquired = True
                    break
                except OSError:
                    time.sleep(0.05)
            if not acquired:
                raise TimeoutError("Fon jarayonini boşqariş qulfini 10 soniyada olib bölmadi")
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def start_background_worker(directory: str | Path) -> tuple[bool, str]:
    """Fon kuzatuvini mustaqil jarayonda işga tuşiradi."""
    if os.name != "nt":
        return False, "Fon rejimi hozirça faqat Windows tizimida işlaydi."
    try:
        with _worker_control_lock():
            _validate_control_path(DATABASE_PATH)
            if not DATABASE_PATH.is_file():
                return False, "Etalon bazasi topilmadi. Avval dasturda etalon yarating."
            database = Database(DATABASE_PATH)
            if not database.verify_baseline_integrity():
                return False, (
                    "Etalon bazasining HMAC imzosi tekşiruvdan ötmadi. "
                    "Xavfsizlik sababli fon kuzatuvi töxtatildi."
                )
            if not database.verify_baseline_root(directory):
                return False, "Tanlangan jild etalon yaratilgan jildga mos emas. Töğri jildni tanlang."
            pid = _read_worker_pid()
            if _worker_mutex_is_active():
                suffix = f" (jarayon raqami {pid})" if pid and _pid_is_running(pid) else ""
                return False, f"Fon kuzatuvi allaqaçon işlayapti{suffix}."

            _validate_control_path(PID_FILE)
            PID_FILE.unlink(missing_ok=True)
            _validate_control_path(STOP_FILE)
            STOP_FILE.unlink(missing_ok=True)
            project_root = Path(__file__).resolve().parents[2]
            entry = project_root / "run.py"
            if getattr(sys, "frozen", False):
                command = [sys.executable, "--fon-kuzatuvi", str(Path(directory).resolve())]
            else:
                python = Path(sys.executable)
                pythonw = python.with_name("pythonw.exe")
                executable = str(pythonw if pythonw.exists() else python)
                command = [executable, str(entry), "--fon-kuzatuvi", str(Path(directory).resolve())]
            flags = (
                getattr(subprocess, "CREATE_NO_WINDOW", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0)
            )
            process = subprocess.Popen(
                command, cwd=str(project_root), creationflags=flags, close_fds=True
            )
            return True, f"Fon kuzatuvini işga tuşiriş buyruği yuborildi (PID {process.pid}); pastdagi holat satrini tekşiring."
    except Exception as exc:
        return False, f"Fon kuzatuvini işga tuşirib bölmadi: {exc}"


def stop_background_worker() -> tuple[bool, str]:
    """Fon jarayoniga xavfsiz töxtaş signalini beradi."""
    if os.name != "nt":
        return False, "Fon rejimi hozirça faqat Windows tizimida işlaydi."
    try:
        with _worker_control_lock():
            _validate_control_path(STOP_FILE)
            STOP_FILE.write_text("stop", encoding="ascii")
            _restrict_acl(STOP_FILE)
        return True, "Fon kuzatuviga xavfsiz töxtaş buyruği yuborildi."
    except Exception as exc:
        return False, f"Fon kuzatuvini töxtatib bölmadi: {exc}"


def run_background_worker(directory: str | Path) -> int:
    """Fon jarayoni; töxtaş belgisi kelgunça kuzatuvni davom ettiradi."""
    logger = logging.getLogger("fim.worker")
    database = Database(DATABASE_PATH)
    monitor = FileMonitor(directory, database)
    owns_worker = False
    try:
        APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not _acquire_worker_mutex():
            logger.info("Ikkinçi fon jarayonining işga tuşişi töxtatildi; boşqa jarayon allaqaçon faol.")
            return 0
        owns_worker = True
        # Töxtatish belgisi işga tuşirişdan oldin yuborilgan bölişi mumkin.
        _validate_control_path(PID_FILE)
        PID_FILE.write_text(str(os.getpid()), encoding="ascii")
        _restrict_acl(PID_FILE)
        logger = _worker_logger()
        if not DATABASE_PATH.is_file() or not database.verify_baseline_integrity():
            raise PermissionError("Etalon bazasi mavjud emas yoki HMAC imzosi tekşiruvdan ötmadi.")
        if not database.verify_baseline_root(directory):
            raise PermissionError("Fon jarayoni uçun tanlangan jild etalon bilan mos emas.")
        logger.info("Fon kuzatuvi işga tuşmoqda: %s", directory)
        monitor.start()
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USERNAME") or "noma'lum"
        try:
            host = socket.gethostname()
        except OSError:
            host = "noma'lum"
        database.add_event(
            "BACKGROUND_STARTED", str(directory),
            details=f"Fon kuzatuvi işga tuşdi; foydalanuvçi={user}; kompyuter={host}; PID={os.getpid()}",
        )
        while True:
            _validate_control_path(STOP_FILE)
            if STOP_FILE.exists():
                break
            observer = monitor._observer
            if monitor._closed or observer is None or not observer.is_alive():
                raise RuntimeError("Fon kuzatuvi ichki himoya yoki kuzatuv nosozligi sababli töxtadi.")
            time.sleep(0.5)
        logger.info("Fon kuzatuvi foydalanuvçi buyruği bilan töxtatildi.")
        database.add_event(
            "BACKGROUND_STOPPED", str(directory),
            details=f"Fon kuzatuvi xavfsiz töxtatildi; PID={os.getpid()}",
        )
        return 0
    except Exception as exc:
        logger.exception("Fon jarayonida xatolik yuz berdi: %s", exc)
        try:
            database.add_event("ERROR", str(directory), details=f"Fon jarayonida xatolik yuz berdi: {exc}")
        except Exception:
            pass
        return 1
    finally:
        monitor.stop()
        if owns_worker:
            PID_FILE.unlink(missing_ok=True)
            STOP_FILE.unlink(missing_ok=True)

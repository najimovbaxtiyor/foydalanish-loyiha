"""Dastur oynasidan mustaqil ishlaydigan fon kuzatuvi."""
from __future__ import annotations

import ctypes
import getpass
import logging
from logging.handlers import RotatingFileHandler
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from fim_app.config.preferences import load_preferences
from fim_app.config.settings import APP_DATA_DIR, DATABASE_PATH
from fim_app.core.hash_engine import has_reparse_component
from fim_app.core.monitor import FileMonitor
from fim_app.security.baseline import _restrict_acl
from fim_app.storage.database import Database

STOP_FILE = APP_DATA_DIR / "worker.stop"
PID_FILE = APP_DATA_DIR / "worker.pid"
WORKER_LOG = APP_DATA_DIR / "worker.log"
FILES_SCOPE_SENTINEL = "@tanlangan-fayllar"
_WORKER_MUTEX_HANDLE = None


def _validate_control_path(path: Path) -> None:
    """Fon jarayonini boshqarish fayllari havola orqali boshqa manzilga yo‘naltirilmasin."""
    if has_reparse_component(path):
        raise PermissionError(
            f"Fon jarayonini boshqarish yo‘lida ramziy havola yoki maxsus yo‘naltirish mavjud: {path}"
        )


def _acquire_worker_mutex() -> bool:
    """Bir foydalanuvchi sessiyasida faqat bitta fon jarayoniga ruxsat beradi."""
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
        err = ctypes.get_last_error()
        if err == 5:
            raise PermissionError(err, "FIM fon jarayoni uchun qulf yaratishga ruxsat berilmadi")
        raise OSError(err, "FIM fon jarayoni uchun qulf yaratilmadi")
    if ctypes.get_last_error() == 183:
        kernel32.CloseHandle(handle)
        return False
    _WORKER_MUTEX_HANDLE = handle
    return True


def _release_worker_mutex() -> None:
    """Fon jarayonining nomlangan Windows qulfini yopadi."""
    global _WORKER_MUTEX_HANDLE
    handle = _WORKER_MUTEX_HANDLE
    _WORKER_MUTEX_HANDLE = None
    if handle and os.name == "nt":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_bool
            kernel32.CloseHandle(handle)
        except (OSError, AttributeError):
            pass


def _worker_mutex_is_active() -> bool:
    """Haqiqiy fon jarayoni qulfini tekshiradi."""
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
        err = ctypes.get_last_error()
        if err == 5:
            raise PermissionError(err, "FIM fon jarayoni qulfini tekshirishga ruxsat berilmadi")
        raise OSError(err, "FIM fon jarayoni qulfini tekshirib bo‘lmadi")
    already_exists = ctypes.get_last_error() == 183
    kernel32.CloseHandle(handle)
    return already_exists


def background_worker_status() -> tuple[bool, int | None]:
    """Fon jarayoni haqiqatan ishlayotganini nomlangan qulf va PID orqali tekshiradi."""
    if os.name != "nt":
        return False, None
    active = _worker_mutex_is_active()
    if not active:
        return False, None
    pid = _read_worker_pid()
    if pid is not None and not _pid_is_running(pid):
        return True, None
    return True, pid


def _read_worker_pid() -> int | None:
    """Jarayon raqami faylini xavfsiz o‘qiydi; xavfsizlik/ruxsat xatolarini yashirmaydi."""
    _validate_control_path(PID_FILE)
    try:
        pid = int(PID_FILE.read_text(encoding="ascii").strip())
    except (FileNotFoundError, ValueError):
        return None
    return pid if pid > 0 else None


def _worker_logger() -> logging.Logger:
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    _validate_control_path(WORKER_LOG)
    logger = logging.getLogger("fim.worker")
    if not logger.handlers:
        handler = RotatingFileHandler(
            WORKER_LOG,
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        logger.addHandler(handler)
        _restrict_acl(WORKER_LOG)
        logger.setLevel(logging.INFO)
    return logger


def _read_tail_lines(path: Path, max_bytes: int = 262144) -> list[str]:
    """Katta log fayllarini xotiraga to‘liq yuklamasdan oxirgi qatorlarni xavfsiz o‘qiydi."""
    size = path.stat().st_size
    if size <= max_bytes:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    with path.open("rb") as stream:
        stream.seek(max(0, size - max_bytes))
        chunk = stream.read()
    lines = chunk.decode("utf-8", errors="replace").splitlines()
    return lines[1:] if len(lines) > 1 else lines


def last_worker_error_line() -> str | None:
    """worker.log faylidan oxirgi aniq ERROR sababini xavfsiz ajratib oladi."""
    try:
        if not WORKER_LOG.is_file() or has_reparse_component(WORKER_LOG):
            return None
        lines = _read_tail_lines(WORKER_LOG)
    except OSError:
        return None
    for line in reversed(lines):
        if " | ERROR | " in line:
            reason = line.split(" | ERROR | ", 1)[1].strip()
            return reason[:300] if reason else None
        if " | CRITICAL | " in line:
            reason = line.split(" | CRITICAL | ", 1)[1].strip()
            return reason[:300] if reason else None
    return None


def _pid_is_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000, STILL_ACTIVE = 259
        ctypes.set_last_error(0)
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            err = ctypes.get_last_error()
            if err == 87:  # ERROR_INVALID_PARAMETER: jarayon mavjud emas
                return False
            if err == 5:  # ERROR_ACCESS_DENIED
                raise PermissionError(err, f"Jarayon holatini tekshirishga ruxsat berilmadi (PID {pid})")
            raise OSError(err, f"OpenProcess xatosi (PID {pid}, kod {err})")
        try:
            exit_code = ctypes.c_uint32(0)
            ctypes.set_last_error(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                err = ctypes.get_last_error()
                if err == 5:
                    raise PermissionError(err, f"GetExitCodeProcess ruxsat bermadi (PID {pid})")
                raise OSError(err, f"GetExitCodeProcess xatosi (PID {pid}, kod {err})")
            return exit_code.value == 259
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except ValueError:
        return False


@contextmanager
def _worker_control_lock():
    """Ishga tushirish va to‘xtatish buyruqlarini jarayonlararo qulf bilan ketma-ket bajaradi."""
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
                raise TimeoutError("Fon jarayonini boshqarish qulfini 10 soniyada olib bo‘lmadi")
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
    """Fon kuzatuvini mustaqil jarayonda ishga tushiradi."""
    if os.name != "nt":
        return False, "Fon rejimi hozircha faqat Windows tizimida ishlaydi."
    try:
        with _worker_control_lock():
            _validate_control_path(DATABASE_PATH)
            if not DATABASE_PATH.is_file():
                return False, "Etalon bazasi topilmadi. Avval dasturda etalon yarating."
            database = Database(DATABASE_PATH)
            if not database.verify_baseline_integrity():
                return False, (
                    "Etalon bazasining HMAC imzosi tekshiruvdan o‘tmadi. "
                    "Xavfsizlik sababli fon kuzatuvi to‘xtatildi."
                )
            scope_getter = getattr(database, "get_baseline_scope", None)
            scope_type, scope_value = scope_getter() if callable(scope_getter) else ("folder", None)
            if scope_type == "files":
                if not scope_value or not database.verify_baseline_targets(scope_value):
                    return False, "Tanlangan fayllar etalon bilan mos emas. Qayta etalon yarating."
                worker_arg = FILES_SCOPE_SENTINEL
            else:
                if not database.verify_baseline_root(directory):
                    return False, "Tanlangan jild etalon yaratilgan jildga mos emas. To‘g‘ri jildni tanlang."
                worker_arg = str(Path(directory).resolve())
            if _worker_mutex_is_active():
                pid = _read_worker_pid()
                suffix = f" (jarayon raqami {pid})" if pid and _pid_is_running(pid) else ""
                return False, f"Fon kuzatuvi allaqachon ishlayapti{suffix}."

            _validate_control_path(PID_FILE)
            PID_FILE.unlink(missing_ok=True)
            _validate_control_path(STOP_FILE)
            STOP_FILE.unlink(missing_ok=True)
            project_root = Path(__file__).resolve().parents[2]
            entry = project_root / "run.py"
            if getattr(sys, "frozen", False):
                command = [sys.executable, "--fon-kuzatuvi", worker_arg]
            else:
                python = Path(sys.executable)
                pythonw = python.with_name("pythonw.exe")
                executable = str(pythonw if pythonw.exists() else python)
                command = [executable, str(entry), "--fon-kuzatuvi", worker_arg]
            # CREATE_NO_WINDOW DETACHED_PROCESS bilan birga ishlatilsa Windows uni e'tiborsiz qoldiradi;
            # shuning uchun CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP va DEVNULL oqimlari ishlatiladi.
            flags = (
                getattr(subprocess, "CREATE_NO_WINDOW", 0)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            )
            process = subprocess.Popen(
                command,
                cwd=str(project_root),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
            time.sleep(0.05)
            exit_code = process.poll()
            if exit_code is not None and exit_code != 0:
                reason = last_worker_error_line()
                suffix = f" Sabab: {reason}" if reason else ""
                return False, f"Fon kuzatuvi ishga tushmadi (chiqish kodi: {exit_code}).{suffix}"
            return True, f"Fon kuzatuvini ishga tushirish buyrug‘i yuborildi (PID {process.pid}); pastdagi holat satrini tekshiring."
    except Exception as exc:
        return False, f"Fon kuzatuvini ishga tushirib bo‘lmadi: {exc}"


def stop_background_worker() -> tuple[bool, str]:
    """Fon jarayoniga xavfsiz to‘xtash signalini beradi."""
    if os.name != "nt":
        return False, "Fon rejimi hozircha faqat Windows tizimida ishlaydi."
    try:
        with _worker_control_lock():
            if not _worker_mutex_is_active():
                _validate_control_path(STOP_FILE)
                STOP_FILE.unlink(missing_ok=True)
                _validate_control_path(PID_FILE)
                PID_FILE.unlink(missing_ok=True)
                return False, "Fon kuzatuvi hozir ishlamayapti."
            _validate_control_path(STOP_FILE)
            STOP_FILE.write_text("stop", encoding="ascii")
            _restrict_acl(STOP_FILE)
        return True, "Fon kuzatuviga xavfsiz to‘xtash buyrug‘i yuborildi."
    except Exception as exc:
        return False, f"Fon kuzatuvini to‘xtatib bo‘lmadi: {exc}"


def run_background_worker(directory: str | Path) -> int:
    """Fon jarayoni; to‘xtash belgisi kelguncha kuzatuvni davom ettiradi."""
    logger = logging.getLogger("fim.worker")
    prefs = load_preferences(DATABASE_PATH.parent / "ui_settings.json")
    database = Database(DATABASE_PATH)
    monitor: FileMonitor | None = None
    owns_worker = False
    try:
        APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not _acquire_worker_mutex():
            logger.info("Ikkinchi fon jarayonining ishga tushishi to‘xtatildi; boshqa jarayon allaqachon faol.")
            return 0
        owns_worker = True
        # To‘xtatish belgisi ishga tushirishdan oldin yuborilgan bo‘lishi mumkin.
        _validate_control_path(PID_FILE)
        PID_FILE.write_text(str(os.getpid()), encoding="ascii")
        _restrict_acl(PID_FILE)
        logger = _worker_logger()
        if not DATABASE_PATH.is_file() or not database.verify_baseline_integrity():
            raise PermissionError("Etalon bazasi mavjud emas yoki HMAC imzosi tekshiruvdan o‘tmadi.")

        target_files = None
        monitor_dir: str | Path = directory
        scope_getter = getattr(database, "get_baseline_scope", None)
        scope_type, scope_value = scope_getter() if callable(scope_getter) else ("folder", None)
        if scope_type == "files":
            if not scope_value or not database.verify_baseline_targets(scope_value):
                raise PermissionError("Fon jarayoni uchun tanlangan fayllar etalon bilan mos emas.")
            if str(directory) != FILES_SCOPE_SENTINEL:
                candidate_path = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
                if not candidate_path.is_file():
                    raise PermissionError(
                        "Fon jarayoniga jild ko‘rsatilgan, ammo etalon tanlangan fayllar rejimida yaratilgan."
                    )
                if os.path.normcase(str(candidate_path)) not in {
                    os.path.normcase(os.path.abspath(str(p))) for p in scope_value
                }:
                    raise PermissionError("Fon jarayoni uchun ko‘rsatilgan fayl etalon bilan mos emas.")
            target_files = scope_value
            monitor_dir = Path(scope_value[0]).parent
            scope_label = f"{len(target_files)} ta tanlangan fayl"
        else:
            if str(directory) == FILES_SCOPE_SENTINEL or not database.verify_baseline_root(directory):
                raise PermissionError("Fon jarayoni uchun tanlangan jild etalon bilan mos emas.")
            scope_label = str(directory)

        monitor = FileMonitor(
            monitor_dir,
            database,
            debounce_seconds=prefs.debounce_seconds,
            target_files=target_files,
        )
        logger.info("Fon kuzatuvi ishga tushmoqda: %s", scope_label)
        monitor.start()
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USERNAME") or "noma’lum"
        try:
            host = socket.gethostname()
        except OSError:
            host = "noma’lum"
        database.add_event(
            "BACKGROUND_STARTED", scope_label,
            details=f"Fon kuzatuvi ishga tushdi; foydalanuvchi={user}; kompyuter={host}; PID={os.getpid()}",
        )
        while True:
            _validate_control_path(STOP_FILE)
            if STOP_FILE.exists():
                break
            observer = monitor._observer
            if monitor._closed or observer is None or not observer.is_alive():
                raise RuntimeError("Fon kuzatuvi ichki himoya yoki kuzatuv nosozligi sababli to‘xtadi.")
            time.sleep(0.5)
        logger.info("Fon kuzatuvi foydalanuvchi buyrug‘i bilan to‘xtatildi.")
        database.add_event(
            "BACKGROUND_STOPPED", str(directory),
            details=f"Fon kuzatuvi xavfsiz to‘xtatildi; PID={os.getpid()}",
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
        if monitor is not None:
            monitor.stop()
        if owns_worker:
            PID_FILE.unlink(missing_ok=True)
            STOP_FILE.unlink(missing_ok=True)
            _release_worker_mutex()

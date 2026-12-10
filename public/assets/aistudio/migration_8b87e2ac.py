"""Eski %LOCALAPPDATA%\\FIM katalogidan %LOCALAPPDATA%\\Integrex katalogiga xavfsiz migratsiya."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from fim_app.config.settings import _data_home, legacy_data_home
from fim_app.core.backups import BackupStore, _valid_digest
from fim_app.core.hash_engine import has_reparse_component
from fim_app.security.baseline import BaselineIntegrity, _restrict_acl
from fim_app.storage.database import Database, _sha256_file


def _key_filename() -> str:
    return "security.key.dpapi" if os.name == "nt" else "security.key"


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
        ctypes.set_last_error(0)
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            err = ctypes.get_last_error()
            if err == 87:
                return False
            if err == 5:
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


def _worker_mutex_is_active() -> bool:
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


def _ensure_no_active_worker(legacy_dir: Path) -> None:
    if _worker_mutex_is_active():
        raise RuntimeError(
            "Fon kuzatuvi faol işlayapti. Migratsiyadan oldin fon kuzatuvini töxtating."
        )
    pid_file = legacy_dir / "worker.pid"
    if pid_file.exists():
        if has_reparse_component(pid_file):
            raise PermissionError(f"Eski fon jarayoni PID fayli xavfsiz emas: {pid_file}")
        try:
            pid = int(pid_file.read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            pid = 0
        if pid and _pid_is_running(pid):
            raise RuntimeError(
                f"Eski FIM fon kuzatuvi (PID {pid}) hali işlayapti. Avval uni töxtating."
            )


@dataclass(frozen=True)
class MigrationCandidate:
    legacy_dir: Path
    target_dir: Path
    legacy_db: Path
    legacy_key: Path
    has_guard: bool
    backup_files_count: int


@dataclass(frozen=True)
class MigrationResult:
    legacy_dir: Path
    target_dir: Path
    baseline_count: int
    event_count: int
    backup_count: int


def _count_legacy_backups(legacy_dir: Path) -> int:
    backups_dir = legacy_dir / "backups"
    if not backups_dir.is_dir() or has_reparse_component(backups_dir):
        return 0
    total = 0
    for root, dirs, files in os.walk(backups_dir, followlinks=False):
        root_path = Path(root)
        dirs[:] = [name for name in dirs if not has_reparse_component(root_path / name)]
        for name in files:
            candidate = root_path / name
            if name.endswith(".bin") and not has_reparse_component(candidate):
                total += 1
    return total


def detect_legacy_migration_candidate(
    legacy_dir: str | Path | None = None,
    target_dir: str | Path | None = None,
) -> MigrationCandidate | None:
    """Yangi Integrex muhitida baza yöq bölgaç, eski FIM katalogi mavjudligini aniqlaydi."""
    legacy = Path(os.path.abspath(os.path.expanduser(os.fspath(legacy_dir or legacy_data_home()))))
    target = Path(os.path.abspath(os.path.expanduser(os.fspath(target_dir or _data_home()))))
    if os.path.normcase(str(legacy)) == os.path.normcase(str(target)):
        return None

    key_name = _key_filename()
    target_db = target / "fim.db"
    target_key = target / key_name
    target_guard = target / "fim.db.event.guard"
    if target_db.exists() or target_key.exists() or target_guard.exists():
        return None

    legacy_db = legacy / "fim.db"
    legacy_key = legacy / key_name
    if not legacy_db.is_file() or not legacy_key.is_file():
        return None

    legacy_guard = legacy / "fim.db.event.guard"
    return MigrationCandidate(
        legacy_dir=legacy,
        target_dir=target,
        legacy_db=legacy_db,
        legacy_key=legacy_key,
        has_guard=legacy_guard.is_file(),
        backup_files_count=_count_legacy_backups(legacy),
    )


def _collect_verified_backup_files(legacy_dir: Path, stage_backups_dir: Path) -> list[tuple[str, Path]]:
    legacy_backups = legacy_dir / "backups"
    if not legacy_backups.exists():
        return []
    if has_reparse_component(legacy_backups) or not legacy_backups.is_dir():
        raise PermissionError("Eski zaxira katalogi oddiy, xavfsiz jild emas.")

    staged: list[tuple[str, Path]] = []
    for root, dirs, files in os.walk(legacy_backups, followlinks=False):
        root_path = Path(root)
        for name in dirs:
            if has_reparse_component(root_path / name):
                raise PermissionError(f"Eski zaxira içida xavfli havola topildi: {root_path / name}")
        for name in sorted(files):
            source = root_path / name
            if has_reparse_component(source) or not source.is_file():
                raise PermissionError(f"Eski zaxira fayli xavfsiz emas: {source}")
            if name.endswith(".tmp"):
                continue
            if not name.endswith(".bin"):
                continue
            digest = _valid_digest(source.stem)
            shard_dir = stage_backups_dir / digest[:2]
            shard_dir.mkdir(parents=True, exist_ok=True)
            staged_file = shard_dir / f"{digest}.bin"
            hasher = hashlib.sha256()
            with source.open("rb") as src_stream, staged_file.open("wb") as dst_stream:
                while True:
                    chunk = src_stream.read(1024 * 1024)
                    if not chunk:
                        break
                    dst_stream.write(chunk)
                    hasher.update(chunk)
                dst_stream.flush()
                os.fsync(dst_stream.fileno())
            if hasher.hexdigest() != digest:
                raise PermissionError(
                    f"Eski zaxira faylining SHA-256 xeşi mos emas ({source.name}); migratsiya rad etildi."
                )
            staged.append((digest, staged_file))
    return staged


def migrate_legacy_data(
    legacy_dir: str | Path | None = None,
    target_dir: str | Path | None = None,
) -> MigrationResult:
    """Eski FIM jildini heç qaçon özgartirmasdan va öçirmasdan Integrex jildiga köçiradi."""
    legacy = Path(os.path.abspath(os.path.expanduser(os.fspath(legacy_dir or legacy_data_home()))))
    target = Path(os.path.abspath(os.path.expanduser(os.fspath(target_dir or _data_home()))))
    if os.path.normcase(str(legacy)) == os.path.normcase(str(target)):
        raise ValueError("Eski va yangi ma'lumotlar katalogi bir xil bölişi mumkin emas.")

    key_name = _key_filename()
    legacy_db = legacy / "fim.db"
    legacy_key = legacy / key_name
    legacy_guard = legacy / "fim.db.event.guard"
    legacy_sig = legacy / "fim.db.baseline.sig"

    target_db = target / "fim.db"
    target_key = target / key_name
    target_guard = target / "fim.db.event.guard"

    if target_db.exists() or target_key.exists() or target_guard.exists():
        raise FileExistsError(
            "Yangi Integrex jildida ma'lumotlar bazasi yoki kalit allaqaçon mavjud; ustidan yoziş rad etildi."
        )
    if not legacy.is_dir() or has_reparse_component(legacy):
        raise PermissionError(f"Eski FIM katalogi topilmadi yoki xavfsiz emas: {legacy}")
    for required in (legacy_db, legacy_key):
        if has_reparse_component(required) or not required.is_file():
            raise PermissionError(f"Eski majburiy fayl topilmadi yoki xavfsiz emas: {required}")
    for optional in (legacy_guard, legacy_sig, legacy / "fim.db-wal", legacy / "fim.db-shm"):
        if optional.exists() and (has_reparse_component(optional) or not optional.is_file()):
            raise PermissionError(f"Eski yordamçi fayl xavfsiz emas: {optional}")
    if target.exists() and (has_reparse_component(target) or not target.is_dir()):
        raise PermissionError(f"Yangi Integrex jildi xavfsiz katalog emas: {target}")

    _ensure_no_active_worker(legacy)

    with tempfile.TemporaryDirectory(prefix=".integrex-migrate-") as work_name:
        work = Path(work_name)
        _restrict_acl(work)
        stage_key = work / key_name
        stage_raw_db = work / "raw_fim.db"
        stage_clean_db = work / "clean_fim.db"
        stage_backups = work / "backups"
        stage_backups.mkdir(parents=True, exist_ok=True)

        # 1. Eski kalitni nusxalab DPAPI/kalit yaroqliligini tekshiramiz.
        if legacy_key.stat().st_size > 64 * 1024:
            raise ValueError("Eski kalit fayli hajmi me'yordan katta.")
        shutil.copyfile(legacy_key, stage_key)
        _restrict_acl(stage_key)
        staged_integrity = BaselineIntegrity(stage_key)
        key_material = staged_integrity._load_existing_key()

        # 2. Eski fim.db.event.guard mavjud bo'lsa, eski fim.db manzili bilan tekshiramiz.
        had_legacy_guard = legacy_guard.exists()
        if had_legacy_guard:
            if legacy_guard.stat().st_size > 1024 * 1024:
                raise ValueError("Eski jurnal himoya fayli hajmi me'yordan katta.")
            try:
                guard = json.loads(legacy_guard.read_text(encoding="utf-8"))
                payload = {"version": int(guard["version"]), "database": str(guard["database"])}
                expected_payload = {"version": 1, "database": str(legacy_db.resolve())}
                if payload != expected_payload or not staged_integrity.verify_payload(
                    payload, str(guard["signature"])
                ):
                    raise PermissionError(
                        "Eski jurnal himoya belgisi (fim.db.event.guard) noto'g'ri yoki asl baza manziliga mos emas."
                    )
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise PermissionError(f"Eski jurnal himoya belgisini tekşirib bölmadi: {exc}") from exc

        # 3. WAL/SHM fayllari bilan birga staging DB yaratib, online backup orqali birlashtiramiz.
        shutil.copyfile(legacy_db, stage_raw_db)
        for suffix in ("-wal", "-shm"):
            sidecar = legacy / f"fim.db{suffix}"
            if sidecar.exists():
                shutil.copyfile(sidecar, work / f"raw_fim.db{suffix}")

        with (
            closing(sqlite3.connect(stage_raw_db, timeout=15)) as raw_conn,
            closing(sqlite3.connect(stage_clean_db, timeout=15)) as clean_conn,
        ):
            raw_conn.backup(clean_conn)
            check = clean_conn.execute("PRAGMA integrity_check").fetchone()
            if not check or str(check[0]).lower() != "ok":
                raise sqlite3.DatabaseError("Eski ma'lumotlar bazasi SQLite yaxlitlik tekşiruvidan ötmadi.")

        # 4. Etalon va hodisalar jurnalining HMAC yaxlitligini tekshiramiz.
        staged_db = Database(stage_clean_db, integrity=staged_integrity)
        with staged_db._connect() as conn:
            has_baseline_hmac = conn.execute(
                "SELECT value FROM security_metadata WHERE key='baseline_hmac'"
            ).fetchone()
            if has_baseline_hmac is None:
                if not legacy_sig.is_file():
                    raise PermissionError("Eski ma'lumotlar bazasida baseline HMAC imzosi topilmadi.")
                records = Database._records(conn)
                if not staged_integrity.verify(records, legacy_sig):
                    raise PermissionError("Eski tashqi baseline imzosi tasdiqlanmadi.")
                conn.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?)",
                    (staged_integrity.sign_value(records),),
                )

        if not staged_db.verify_baseline_integrity():
            raise PermissionError("Eski etalon bazasining HMAC imzosi tasdiqlanmadi; migratsiya rad etildi.")

        if had_legacy_guard:
            staged_db._write_event_guard()
        else:
            staged_db._ensure_event_anchor()
        if not staged_db.verify_event_integrity():
            raise PermissionError("Eski nazorat jurnalining HMAC zanjiri tasdiqlanmadi; migratsiya rad etildi.")

        # 5. Zaxira .bin fayllarini SHA-256 orqali tekshirib stage qilamiz.
        staged_backups = _collect_verified_backup_files(legacy, stage_backups)

        # 6. Yangi Integrex jildiga yozamiz; xatolik bo'lsa to'liq rollback qilamiz.
        target_existed = target.exists()
        backups_root = target / "backups"
        backups_root_existed = backups_root.exists()
        created_files: list[Path] = []
        created_dirs: list[Path] = []

        try:
            if not target_existed:
                target.mkdir(parents=True, exist_ok=True)
                created_dirs.append(target)
            _restrict_acl(target)

            # Kalitni atomik joylashtiramiz.
            fd = os.open(target_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created_files.append(target_key)
            with os.fdopen(fd, "wb") as stream:
                stream.write(stage_key.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            _restrict_acl(target_key)
            if BaselineIntegrity(target_key)._load_existing_key() != key_material:
                raise PermissionError("Yangi katalogdagi kalit asl kalit bilan mos kelmadi.")

            # SQLite bazani online backup bilan yangi katalogga ko'chiramiz.
            with (
                closing(sqlite3.connect(stage_clean_db, timeout=15)) as src_clean,
                closing(sqlite3.connect(target_db, timeout=15)) as dst_conn,
            ):
                created_files.append(target_db)
                src_clean.backup(dst_conn)
                dst_conn.execute("PRAGMA journal_mode = WAL")
                check = dst_conn.execute("PRAGMA integrity_check").fetchone()
                if not check or str(check[0]).lower() != "ok":
                    raise sqlite3.DatabaseError("Yangi bazada SQLite yaxlitlik tekşiruvi muvaffaqiyatsiz.")
            _restrict_acl(target_db)

            # Yangi fim.db manziliga bog'langan event guard yaratamiz.
            target_database = Database(target_db, integrity=BaselineIntegrity(target_key))
            target_database._write_event_guard()
            created_files.append(target_guard)

            # Zaxiralarni ko'chiramiz.
            if staged_backups:
                if not backups_root_existed:
                    backups_root.mkdir(parents=True, exist_ok=True)
                    created_dirs.append(backups_root)
                _restrict_acl(backups_root)
                for digest, staged_file in staged_backups:
                    shard = backups_root / digest[:2]
                    if not shard.exists():
                        shard.mkdir(parents=True, exist_ok=True)
                        created_dirs.append(shard)
                    _restrict_acl(shard)
                    destination = shard / f"{digest}.bin"
                    if not destination.exists():
                        shutil.copyfile(staged_file, destination)
                        created_files.append(destination)
                    elif _sha256_file(destination) != digest:
                        raise PermissionError(f"Yangi zaxirada SHA-256 ziddiyati: {destination}")
                    _restrict_acl(destination)

            # Yakuniy kriptografik tasdiq.
            if not target_database.verify_baseline_integrity():
                raise PermissionError("Yangi Integrex jildidagi etalon imzosi tasdiqlanmadi.")
            if not target_database.verify_event_integrity():
                raise PermissionError("Yangi Integrex jildidagi jurnal imzosi tasdiqlanmadi.")
            backup_store = BackupStore(backups_root)
            for digest, _ in staged_backups:
                if not backup_store.has_snapshot(digest):
                    raise PermissionError(f"Yangi zaxira nusxasi SHA-256 tekşiruvidan ötmadi: {digest}")

            baseline_count = target_database.count_baseline()
            event_count = target_database.count_events()
            return MigrationResult(
                legacy_dir=legacy,
                target_dir=target,
                baseline_count=baseline_count,
                event_count=event_count,
                backup_count=len(staged_backups),
            )
        except Exception:
            for sidecar in (target / "fim.db-wal", target / "fim.db-shm"):
                sidecar.unlink(missing_ok=True)
            for created_file in reversed(created_files):
                try:
                    created_file.unlink(missing_ok=True)
                except OSError:
                    pass
            for created_dir in reversed(created_dirs):
                try:
                    if created_dir.exists() and not any(created_dir.iterdir()):
                        created_dir.rmdir()
                except OSError:
                    pass
            raise

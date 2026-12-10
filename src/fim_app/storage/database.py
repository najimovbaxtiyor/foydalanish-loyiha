"""SQLite saqlash qatlami; baseline imzosi DB tranzaksiyasi bilan atomik saqlanadi."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import zipfile
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from fim_app.security.baseline import BaselineIntegrity, _restrict_acl
from fim_app.core.hash_engine import has_reparse_component


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class Database:
    def __init__(self, database_path: str | Path = "data/fim.db",
                 integrity: BaselineIntegrity | None = None) -> None:
        self.database_path = Path(os.path.abspath(os.path.expanduser(os.fspath(database_path))))
        self.integrity = integrity or BaselineIntegrity()
        self._storage_acl_ready = os.name != "nt"
        self._acl_lock = threading.Lock()
        # Eski versiyadagi tashqi imzo faylini migratsiya uchun saqlab qolamiz.
        self.signature_path = self.database_path.with_suffix(self.database_path.suffix + ".baseline.sig")
        self._lock = threading.RLock()

    @contextmanager
    def _connect(self, timeout: float = 15.0) -> Iterator[sqlite3.Connection]:
        # DB fayli yoki uning ota kataloglari link bo'lsa SQLite targetga ergashmasin.
        if has_reparse_component(self.database_path.parent):
            raise PermissionError("Ma'lumotlar bazasi jildi ramziy havola yoki maxsus yönaltirilgan manzil bölişi mumkin emas.")
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(self.database_path):
            raise PermissionError("Ma'lumotlar bazasi fayli ramziy havola yoki maxsus yönaltirilgan manzil bölişi mumkin emas.")
        if not self._storage_acl_ready:
            with self._acl_lock:
                if not self._storage_acl_ready:
                    self._secure_storage_acl()
                    self._storage_acl_ready = True
        timeout_val = max(0.05, float(timeout))
        connection = sqlite3.connect(self.database_path, timeout=timeout_val)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {int(round(timeout_val * 1000))}")
            connection.execute("PRAGMA trusted_schema = OFF")
            with connection:
                yield connection
        finally:
            connection.close()

    @staticmethod
    def _records(connection: sqlite3.Connection) -> list[dict[str, Any]]:
        return [dict(row) for row in connection.execute(
            "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline ORDER BY path"
        ).fetchall()]

    def _secure_storage_acl(self) -> None:
        """Windows'da FIM ma'lumotlar katalogi va DB faylini foydalanuvchi/SYSTEM bilan cheklaydi."""
        if os.name != "nt":
            return
        user = os.environ.get("USERNAME")
        domain = os.environ.get("USERDOMAIN")
        if not user:
            raise PermissionError("Windows foydalanuvçisi aniqlanmadi; ma'lumotlar bazasiga kiriş ruxsatlari örnatilmadi.")
        account = f"{domain}\\{user}" if domain else user
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.run(
            ["icacls", str(self.database_path.parent), "/inheritance:r", "/grant:r",
             f"{account}:(OI)(CI)(F)", "*S-1-5-18:(OI)(CI)(F)"],
            check=True, capture_output=True, text=True,
            creationflags=flags,
        )
        if self.database_path.exists():
            subprocess.run(
                ["icacls", str(self.database_path), "/inheritance:r", "/grant:r",
                 f"{account}:(F)", "*S-1-5-18:(F)"],
                check=True, capture_output=True, text=True,
                creationflags=flags,
            )

    def initialize(self) -> None:
        database_was_present = self.database_path.is_file()
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS baseline (
                    path TEXT PRIMARY KEY, sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
                    path TEXT NOT NULL, old_sha256 TEXT, new_sha256 TEXT,
                    details TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    previous_hmac TEXT, event_hmac TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
                CREATE INDEX IF NOT EXISTS idx_events_path ON events(path);
                CREATE TABLE IF NOT EXISTS security_metadata (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
            """)
            event_columns = {row["name"] for row in connection.execute("PRAGMA table_info(events)")}
            if "previous_hmac" not in event_columns:
                connection.execute("ALTER TABLE events ADD COLUMN previous_hmac TEXT")
            if "event_hmac" not in event_columns:
                connection.execute("ALTER TABLE events ADD COLUMN event_hmac TEXT")
            row = connection.execute(
                "SELECT value FROM security_metadata WHERE key='baseline_hmac'"
            ).fetchone()
            if row is None:
                records = self._records(connection)
                if database_was_present and not self.integrity.verify(records, self.signature_path):
                    # Mavjud eski DB uchun ham bo'sh baseline'ni avtomatik qayta imzolamaymiz.
                    self._secure_storage_acl()
                    return
                if not database_was_present:
                    self.integrity.ensure_key()
                signature = self.integrity.sign_value(records)
                connection.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?)",
                    (signature,),
                )
        self._secure_storage_acl()
        self._ensure_event_anchor()

    def _baseline_root(self, connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='baseline_root'"
        ).fetchone()
        return str(row["value"]) if row and row["value"] else None

    def _baseline_targets(self, connection: sqlite3.Connection) -> list[str] | None:
        row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='baseline_targets'"
        ).fetchone()
        if not row or not row["value"]:
            return None
        parsed = json.loads(str(row["value"]))
        if not isinstance(parsed, list) or not all(isinstance(item, str) and item for item in parsed):
            raise ValueError("Etalon fayllar röyxati formati notöğri")
        return parsed

    def _signature_context(self, connection: sqlite3.Connection) -> dict[str, Any] | None:
        root = self._baseline_root(connection)
        targets = self._baseline_targets(connection)
        if root and targets is not None:
            return {"root": root, "targets": targets}
        if targets is not None:
            return {"targets": targets}
        if root:
            return {"root": root}
        return None

    @staticmethod
    def _normalize_root(directory: str | Path) -> str:
        raw_root = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
        if has_reparse_component(raw_root):
            raise ValueError("Etalonning asosiy jildi ramziy havola yoki Windows maxsus yönaltirilgan manzili bölişi mumkin emas")
        root = raw_root.resolve(strict=False)
        if not root.is_dir():
            raise ValueError("Etalonning asosiy jildi mavjud jild bölişi kerak")
        return str(root)

    @staticmethod
    def _normalize_targets(targets: Iterable[str | Path]) -> list[str]:
        by_norm: dict[str, str] = {}
        for item in targets:
            raw_path = Path(os.path.abspath(os.path.expanduser(os.fspath(item))))
            if has_reparse_component(raw_path):
                raise ValueError(
                    f"Tanlangan fayl ramziy havola yoki Windows maxsus yönaltirilgan manzil orqali ötadi: {raw_path}"
                )
            resolved = raw_path.resolve(strict=False)
            if resolved.exists() and resolved.is_dir():
                raise ValueError(f"Tanlangan manzil fayl emas, jild: {resolved}")
            canonical = str(resolved)
            norm = os.path.normcase(canonical)
            by_norm.setdefault(norm, canonical)
        if not by_norm:
            raise ValueError("Etalon uçun kamida bitta fayl tanlanişi kerak")
        return [by_norm[key] for key in sorted(by_norm)]

    @staticmethod
    def _normalize_baseline_path(
        path: str | Path,
        root: str | Path | None,
        targets: Iterable[str] | None = None,
    ) -> str:
        if targets is not None:
            target_map = {os.path.normcase(str(item)): str(item) for item in targets}
            raw_candidate = Path(os.path.abspath(os.path.expanduser(os.fspath(path))))
            if has_reparse_component(raw_candidate):
                raise ValueError(f"Etalon fayli ramziy havola yoki maxsus yönaltirilgan manzil içida joylaşgan: {raw_candidate}")
            resolved_candidate = str(raw_candidate.resolve(strict=False))
            matched = target_map.get(os.path.normcase(resolved_candidate)) or target_map.get(os.path.normcase(str(raw_candidate)))
            if matched is None:
                raise ValueError(f"Etalon fayli tanlangan fayllar röyxatida emas: {raw_candidate}")
            return matched
        # Root bilan bog'lanmagan eski/test bazalarida mavjud yo'l formatini saqlaymiz.
        if root is None:
            return str(path)
        candidate = Path(os.path.abspath(os.path.expanduser(os.fspath(path))))
        normalized_root = Path(os.path.abspath(os.fspath(root)))
        if has_reparse_component(candidate):
            raise ValueError(f"Etalon fayli ramziy havola yoki maxsus yönaltirilgan manzil içida joylaşgan: {candidate}")
        try:
            common = os.path.normcase(os.path.commonpath((str(normalized_root), str(candidate))))
        except ValueError as exc:
            raise ValueError("Etalon fayli asosiy jilddan taşqarida") from exc
        norm_root = os.path.normcase(str(normalized_root))
        norm_candidate = os.path.normcase(str(candidate))
        if common != norm_root or norm_candidate == norm_root:
            raise ValueError(f"Etalon fayli asosiy jild içida bölişi kerak: {candidate}")
        return str(candidate)

    @staticmethod
    def _find_baseline_row(connection: sqlite3.Connection, path: str) -> sqlite3.Row | None:
        row = connection.execute(
            "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline WHERE path=?",
            (path,),
        ).fetchone()
        if row is not None or os.name != "nt":
            return row
        target_norm = os.path.normcase(os.path.abspath(os.path.expanduser(path)))
        for candidate in connection.execute(
            "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline"
        ):
            stored_norm = os.path.normcase(os.path.abspath(os.path.expanduser(str(candidate["path"]))))
            if stored_norm == target_norm:
                return candidate
        return None

    def verify_baseline_root(self, directory: str | Path) -> bool:
        try:
            with self._connect() as connection:
                if self._baseline_targets(connection) is not None:
                    return False
                stored = self._baseline_root(connection)
                return bool(stored) and os.path.normcase(stored) == os.path.normcase(self._normalize_root(directory))
        except (OSError, sqlite3.Error, ValueError):
            return False

    def verify_baseline_targets(self, targets: Iterable[str | Path]) -> bool:
        try:
            normalized = self._normalize_targets(targets)
            with self._connect() as connection:
                if self._baseline_root(connection) is not None:
                    return False
                stored = self._baseline_targets(connection)
                if stored is None:
                    return False
                return [os.path.normcase(item) for item in stored] == [
                    os.path.normcase(item) for item in normalized
                ]
        except (OSError, sqlite3.Error, ValueError):
            return False

    def get_baseline_scope(self) -> tuple[str | None, Any]:
        """Imzolangan etalon qamrovini ('folder', root) yoki ('files', [paths]) tarzida qaytaradi."""
        with self._connect() as connection:
            connection.execute("BEGIN")
            signature = self._signature(connection)
            if not signature:
                raise PermissionError("Etalon imzosi mavjud emas; qamrovni işonçli aniqlab bölmaydi.")
            context = self._signature_context(connection)
            if not self.integrity.verify_value(self._records(connection), signature, context=context):
                raise PermissionError("Etalon yaxlitligi tasdiqlanmadi.")
            targets = self._baseline_targets(connection)
            if targets is not None:
                return "files", targets
            root = self._baseline_root(connection)
            if root:
                return "folder", root
            return None, None

    def _signature(self, connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='baseline_hmac'"
        ).fetchone()
        return str(row["value"]) if row else None

    def verify_baseline_integrity(self) -> bool:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN")
                signature = self._signature(connection)
                if not signature:
                    return False
                context = self._signature_context(connection)
                return self.integrity.verify_value(self._records(connection), signature, context=context)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return False

    def count_baseline(self) -> int:
        """Etalon imzosini ayni SQLite snapshot ichida tekshirib, fayllar sonini qaytaradi."""
        with self._connect() as connection:
            connection.execute("BEGIN")
            signature = self._signature(connection)
            if not signature:
                raise PermissionError("Etalon imzosi mavjud emas; fayllar sonini işonçli aniqlab bölmaydi.")
            context = self._signature_context(connection)
            if not self.integrity.verify_value(self._records(connection), signature, context=context):
                raise PermissionError("Etalon yaxlitligi tasdiqlanmadi; fayllar soni körsatilmaydi.")
            row = connection.execute("SELECT COUNT(*) AS total FROM baseline").fetchone()
            return int(row["total"])

    def _require_trusted_baseline(self) -> None:
        if not self.verify_baseline_integrity():
            raise PermissionError(
                "Etalon baza imzosi notöğri yoki mavjud emas. "
                "Ma'lumotlarni avtomatik qayta imzolaş xavfsizlik sababli bloklandi."
            )

    @staticmethod
    def _validate_digest(sha256: str) -> str:
        if len(sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha256):
            raise ValueError("SHA-256 qiymati 64 ta ön oltilik sanoq belgidan iborat bölişi kerak")
        return sha256.lower()

    def _write_signature(self, connection: sqlite3.Connection) -> None:
        context = self._signature_context(connection)
        signature = self.integrity.sign_value(self._records(connection), context=context)
        connection.execute(
            """INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
            (signature,),
        )

    def replace_baseline(
        self,
        records: Iterable[Mapping[str, Any]],
        root: str | Path | None = None,
        targets: Iterable[str | Path] | None = None,
    ) -> int:
        """Faqat to'liq skan natijasini bitta atomik tranzaksiyada almashtirish uchun."""
        if root is not None and targets is not None:
            raise ValueError("Etalon bir vaqtning özida ham jild, ham fayllar röyxatiga boğlanmaydi")
        normalized = []
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon bazasi işonçli emas; almaştiriş taqiqlandi.")
            current_root = self._baseline_root(connection)
            current_targets = self._baseline_targets(connection)
            if root is not None:
                effective_root: str | None = self._normalize_root(root)
                effective_targets: list[str] | None = None
            elif targets is not None:
                effective_root = None
                effective_targets = self._normalize_targets(targets)
            else:
                effective_root = current_root
                effective_targets = current_targets
            for item in records:
                path = self._normalize_baseline_path(
                    str(item["path"]), effective_root, targets=effective_targets
                )
                digest = self._validate_digest(str(item["sha256"]))
                size = int(item.get("size", 0))
                mtime_ns = int(item.get("mtime_ns", 0))
                if size < 0 or mtime_ns < 0:
                    raise ValueError("Fayl hajmi va özgartirilgan vaqt qiymati manfiy bölişi mumkin emas")
                normalized.append((path, digest, size, mtime_ns))
            if root is not None:
                connection.execute("DELETE FROM security_metadata WHERE key='baseline_targets'")
                connection.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_root',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (effective_root,),
                )
            elif targets is not None:
                connection.execute("DELETE FROM security_metadata WHERE key='baseline_root'")
                connection.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_targets',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (json.dumps(effective_targets, ensure_ascii=False, separators=(",", ":")),),
                )
            connection.execute("DELETE FROM baseline")
            connection.executemany("""
                INSERT INTO baseline(path, sha256, size, mtime_ns)
                VALUES (?, ?, ?, ?)
            """, normalized)
            self._write_signature(connection)
        return len(normalized)

    def set_baseline(self, path: str, sha256: str, size: int = 0, mtime_ns: int = 0) -> None:
        digest = self._validate_digest(sha256)
        if size < 0 or mtime_ns < 0:
            raise ValueError("Fayl hajmi va özgartirilgan vaqt qiymati manfiy bölişi mumkin emas")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon bazasi işonçli emas; özgartiriş taqiqlandi.")
            path = self._normalize_baseline_path(
                path,
                self._baseline_root(connection),
                targets=self._baseline_targets(connection),
            )
            existing = self._find_baseline_row(connection, path)
            target_path = str(existing["path"]) if existing is not None else path
            connection.execute("""
                INSERT INTO baseline(path, sha256, size, mtime_ns, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256,
                size=excluded.size, mtime_ns=excluded.mtime_ns, updated_at=CURRENT_TIMESTAMP
            """, (target_path, digest, size, mtime_ns))
            self._write_signature(connection)

    def get_baseline(self, path: str) -> dict[str, Any] | None:
        self._require_trusted_baseline()
        with self._connect() as connection:
            row = self._find_baseline_row(connection, path)
            return dict(row) if row else None

    def get_all_baseline(self) -> list[dict[str, Any]]:
        self._require_trusted_baseline()
        with self._connect() as connection:
            return [dict(row) for row in connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline ORDER BY path"
            ).fetchall()]

    def remove_baseline(self, path: str) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon bazasi işonçli emas; özgartiriş taqiqlandi.")
            path = self._normalize_baseline_path(
                path,
                self._baseline_root(connection),
                targets=self._baseline_targets(connection),
            )
            existing = self._find_baseline_row(connection, path)
            target_path = str(existing["path"]) if existing is not None else path
            connection.execute("DELETE FROM baseline WHERE path=?", (target_path,))
            self._write_signature(connection)

    @staticmethod
    def _event_payload(row: Mapping[str, Any]) -> dict[str, Any]:
        return {key: row[key] for key in (
            "id", "event_type", "path", "old_sha256", "new_sha256",
            "details", "created_at", "previous_hmac"
        )}

    def add_event(self, event_type: str, path: str, old_sha256: str | None = None,
                  new_sha256: str | None = None, details: str | None = None) -> int:
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnali yoki uning alohida himoya belgisi buzilgan; yangi yozuv qöşiş taqiqlandi.")
            previous = connection.execute(
                "SELECT event_hmac FROM events WHERE event_hmac IS NOT NULL ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous_hmac = str(previous["event_hmac"]) if previous else "GENESIS"
            cursor = connection.execute(
                """INSERT INTO events(event_type,path,old_sha256,new_sha256,details,previous_hmac)
                   VALUES (?,?,?,?,?,?)""",
                (event_type, path, old_sha256, new_sha256, details, previous_hmac),
            )
            event_id = int(cursor.lastrowid)
            row = connection.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            signature = self.integrity.sign_payload(self._event_payload(dict(row)))
            connection.execute("UPDATE events SET event_hmac=? WHERE id=?", (signature, event_id))
            self._write_event_anchor(connection, event_id, signature)
            return event_id

    @staticmethod
    def _anchor_payload(last_id: int, last_hmac: str) -> dict[str, Any]:
        return {"last_id": int(last_id), "last_hmac": str(last_hmac)}

    @property
    def _event_guard_path(self) -> Path:
        return self.database_path.with_suffix(self.database_path.suffix + ".event.guard")

    def _write_event_guard(self) -> None:
        """DB ichidagi anchor o'chirilishini aniqlash uchun alohida guard fayl yaratadi."""
        path = self._event_guard_path
        if path.exists():
            return
        payload = {"version": 1, "database": str(self.database_path.resolve())}
        guard = {**payload, "signature": self.integrity.sign_payload(payload)}
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                stream.write(json.dumps(guard, sort_keys=True, separators=(",", ":")))
                stream.flush()
                os.fsync(stream.fileno())
            # Himoyani atomik e'lon qilishdan oldin vaqtinchalik faylga qo'llaymiz.
            _restrict_acl(temporary)
            os.replace(temporary, path)
            # Guard DB bilan bir katalogda turgani uchun ACL alohida cheklanadi.
            _restrict_acl(path)
        finally:
            temporary.unlink(missing_ok=True)

    def _verify_event_guard(self) -> bool:
        try:
            guard = json.loads(self._event_guard_path.read_text(encoding="utf-8"))
            payload = {"version": int(guard["version"]), "database": str(guard["database"])}
            expected = {"version": 1, "database": str(self.database_path.resolve())}
            return payload == expected and self.integrity.verify_payload(payload, str(guard["signature"]))
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def _write_event_anchor(self, connection: sqlite3.Connection, last_id: int, last_hmac: str) -> None:
        payload = self._anchor_payload(last_id, last_hmac)
        anchor = {**payload, "signature": self.integrity.sign_payload(payload)}
        connection.execute(
            "INSERT INTO security_metadata(key,value) VALUES('event_anchor',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(anchor, sort_keys=True, separators=(",", ":")),),
        )
        connection.execute(
            "INSERT INTO security_metadata(key,value) VALUES('event_anchor_initialized','1') "
            "ON CONFLICT(key) DO UPDATE SET value='1'"
        )
        self._write_event_guard()

    def _verify_event_integrity_connection(self, connection: sqlite3.Connection) -> bool:
        """Jurnalni xotiraga to'liq yuklamasdan, oqim bo'yicha tekshiradi."""
        cursor = connection.execute("SELECT * FROM events ORDER BY id ASC")
        previous = "GENESIS"
        saw_signed_event = False
        last_signed = "GENESIS"
        current_last_id = 0

        def signed_rows():
            nonlocal previous, saw_signed_event, last_signed, current_last_id
            while True:
                batch = cursor.fetchmany(512)
                if not batch:
                    break
                for raw in batch:
                    row = dict(raw)
                    current_last_id = int(row["id"])
                    signature = row.get("event_hmac")
                    if not signature:
                        if saw_signed_event:
                            raise ValueError("Imzolangan nazorat jurnalida imzosiz uziliş mavjud")
                        continue
                    if row.get("previous_hmac") != previous:
                        raise ValueError("Nazorat jurnalidagi HMAC zanjiri boğlanişi notöğri")
                    previous = str(signature)
                    last_signed = previous
                    saw_signed_event = True
                    yield self._event_payload(row), previous

        try:
            if not self.integrity.verify_payloads(signed_rows()):
                return False
        except (ValueError, KeyError, TypeError):
            return False
        initialized = connection.execute(
            "SELECT value FROM security_metadata WHERE key='event_anchor_initialized'"
        ).fetchone()
        if not initialized or initialized["value"] != "1":
            return False
        anchor_row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='event_anchor'"
        ).fetchone()
        if not anchor_row:
            return False
        try:
            anchor = json.loads(str(anchor_row["value"]))
            payload = self._anchor_payload(int(anchor["last_id"]), str(anchor["last_hmac"]))
            if not self.integrity.verify_payload(payload, str(anchor["signature"])):
                return False
        except (ValueError, KeyError, TypeError):
            return False
        return payload["last_id"] == current_last_id and payload["last_hmac"] == last_signed

    def _ensure_event_anchor(self) -> None:
        """DB anchor bilan alohida guard faylini bog'laydi; guard bo'lsa anchor qayta yaratilmaydi."""
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            initialized = connection.execute(
                "SELECT 1 FROM security_metadata WHERE key='event_anchor_initialized'"
            ).fetchone()
            existing_anchor = connection.execute(
                "SELECT 1 FROM security_metadata WHERE key='event_anchor'"
            ).fetchone()
            if self._event_guard_path.exists():
                # Guard bor, lekin DB anchor/marker yo'qolgan bo'lsa, qayta yaratish taqiqlanadi.
                if not self._verify_event_guard() or not initialized or not existing_anchor:
                    return
                return
            if initialized and existing_anchor:
                if self._verify_event_integrity_connection(connection):
                    self._write_event_guard()
                return
            cursor = connection.execute("SELECT * FROM events ORDER BY id ASC")
            previous = "GENESIS"
            last_signed = "GENESIS"
            saw_signed = False
            last_id = 0

            def signed_rows():
                nonlocal previous, last_signed, saw_signed, last_id
                while True:
                    batch = cursor.fetchmany(512)
                    if not batch:
                        break
                    for raw in batch:
                        row = dict(raw)
                        last_id = int(row["id"])
                        signature = row.get("event_hmac")
                        if not signature:
                            if saw_signed:
                                raise ValueError("Imzolangan nazorat jurnalida imzosiz uziliş mavjud")
                            continue
                        if row.get("previous_hmac") != previous:
                            raise ValueError("Nazorat jurnalidagi HMAC zanjiri boğlanişi notöğri")
                        previous = str(signature)
                        last_signed = previous
                        saw_signed = True
                        yield self._event_payload(row), previous

            try:
                trusted = self.integrity.verify_payloads(signed_rows())
            except (ValueError, KeyError, TypeError):
                return
            if not trusted:
                return
            self._write_event_anchor(connection, last_id, last_signed)

    def verify_event_integrity(self) -> bool:
        try:
            if not self._verify_event_guard():
                return False
            with self._connect() as connection:
                connection.execute("BEGIN")
                return self._verify_event_integrity_connection(connection)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return False

    def iter_events(self, limit: int | None = None, batch_size: int = 512):
        """Jurnalni yaxlitligini tekshirgach, kichik partiyalarda o'qiydi."""
        if limit is not None and limit < 1:
            raise ValueError("Körsatiş çegarasi kamida 1 bölişi kerak")
        if batch_size < 1:
            raise ValueError("Öqiş bölagi hajmi kamida 1 bölişi kerak")
        with self._connect() as connection:
            # Bir xil SQLite read snapshot ichida tekshiruv va o'qish bajariladi.
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnalining HMAC zanjiri buzilgan. Jurnalni körsatiş taqiqlandi.")
            sql = "SELECT * FROM events ORDER BY id DESC"
            params: tuple[Any, ...] = ()
            if limit is not None:
                sql += " LIMIT ?"
                params = (limit,)
            cursor = connection.execute(sql, params)
            while True:
                batch = cursor.fetchmany(batch_size)
                if not batch:
                    break
                for raw in batch:
                    row = dict(raw)
                    row["integrity_status"] = "HMAC bilan tasdiqlangan" if row.get("event_hmac") else "Eski yozuv — imzosiz"
                    yield row

    def count_events(self) -> int:
        """Jurnal yaxlitligini tekshirib, hodisalar sonini xotiraga yuklamasdan qaytaradi."""
        with self._connect() as connection:
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnali yaxlitligi tasdiqlanmadi.")
            row = connection.execute("SELECT COUNT(*) AS total FROM events").fetchone()
            return int(row["total"])

    def get_events(self, limit: int = 500) -> list[dict[str, Any]]:
        return list(self.iter_events(limit=limit))

    @staticmethod
    def _stat_marker(path: Path) -> tuple[bool, int, int]:
        try:
            if has_reparse_component(path):
                raise PermissionError(f"Xavfsiz bölmağan fayl havolasi aniqlandi: {path}")
            st = path.lstat()
            return (True, int(st.st_size), int(st.st_mtime_ns))
        except FileNotFoundError:
            return (False, 0, 0)

    def get_event_poll_hint(
        self, timeout: float = 0.25
    ) -> tuple[int, str | None, tuple[bool, int, int], tuple[tuple[bool, int, int], ...]]:
        """Butun HMAC zanjirini tekşirmasdan, O(1) WAL/DB holati va oxirgi hodisa belgisini qaytaradi."""
        guard_stat = self._stat_marker(self._event_guard_path)
        wal_path = Path(f"{self.database_path}-wal")
        storage_stat = (
            self._stat_marker(self.database_path),
            self._stat_marker(wal_path),
        )
        with self._connect(timeout=timeout) as connection:
            connection.execute("BEGIN")
            max_row = connection.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM events").fetchone()
            anchor_row = connection.execute(
                "SELECT value FROM security_metadata WHERE key='event_anchor'"
            ).fetchone()
            max_id = int(max_row["max_id"]) if max_row else 0
            anchor = str(anchor_row["value"]) if anchor_row and anchor_row["value"] is not None else None
        return max_id, anchor, guard_stat, storage_stat

    def get_events_since_verified(
        self,
        after_id: int = 0,
        limit: int | None = None,
        batch_size: int = 512,
        timeout: float = 0.5,
    ) -> tuple[int, str | None, list[dict[str, Any]]]:
        """Jurnal HMAC yaxlitligini tekşirib, after_id dan keyingi yangi hodisalarni vaqt tartibida qaytaradi."""
        if after_id < 0:
            raise ValueError("after_id manfiy bölişi mumkin emas")
        if limit is not None and limit < 1:
            raise ValueError("Körsatiş çegarasi kamida 1 bölişi kerak")
        if batch_size < 1:
            raise ValueError("Öqiş bölagi hajmi kamida 1 bölişi kerak")
        with self._connect(timeout=timeout) as connection:
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnalining HMAC zanjiri buzilgan. Jurnalni körsatiş taqiqlandi.")
            max_row = connection.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM events").fetchone()
            anchor_row = connection.execute(
                "SELECT value FROM security_metadata WHERE key='event_anchor'"
            ).fetchone()
            current_max_id = int(max_row["max_id"]) if max_row else 0
            current_anchor = str(anchor_row["value"]) if anchor_row and anchor_row["value"] is not None else None
            cursor = connection.execute(
                "SELECT * FROM events WHERE id > ? ORDER BY id ASC",
                (int(after_id),),
            )
            rows: list[dict[str, Any]] = []
            while True:
                batch = cursor.fetchmany(batch_size)
                if not batch:
                    break
                for raw in batch:
                    row = dict(raw)
                    row["integrity_status"] = (
                        "HMAC bilan tasdiqlangan" if row.get("event_hmac") else "Eski yozuv — imzosiz"
                    )
                    rows.append(row)
            if limit is not None and len(rows) > limit:
                rows = rows[-limit:]
            return current_max_id, current_anchor, rows


    def export_secure_backup(self, destination: str | Path) -> Path:
        """Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisini imzolangan arxivga saqlaydi."""
        if os.name != "nt":
            raise OSError("Himoyalangan zaxira arxivi Windows DPAPI bilan işlaydigan tizimda yaratiladi.")
        target = Path(os.path.abspath(os.path.expanduser(os.fspath(destination))))
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"Zaxira manzili jild bölişi mumkin emas: {target}")
        if has_reparse_component(target) or has_reparse_component(target.parent):
            raise PermissionError("Zaxira manzili ramziy havola yoki maxsus yönaltirilgan jild orqali ötmasligi kerak.")
        protected_files = (self.database_path, self.integrity.key_path, self._event_guard_path)
        normalized_target = os.path.normcase(os.path.abspath(str(target)))
        for protected in protected_files:
            normalized_protected = os.path.normcase(os.path.abspath(str(protected)))
            if normalized_target == normalized_protected:
                raise ValueError("Zaxira arxivini dastur ma'lumotlari fayli ustiga yozib bölmaydi.")
            if target.exists() and protected.exists():
                try:
                    if os.path.samefile(target, protected):
                        raise ValueError("Zaxira arxivini himoyalangan dastur faylining qattiq havolasi ustiga yozib bölmaydi.")
                except OSError:
                    pass
        if not self.verify_baseline_integrity():
            raise PermissionError("Etalon yaxlitligi tasdiqlanmadi; zaxira yaratiş rad etildi.")
        if not self.verify_event_integrity():
            raise PermissionError("Nazorat jurnali yaxlitligi tasdiqlanmadi; zaxira yaratiş rad etildi.")
        if has_reparse_component(self.integrity.key_path) or not self.integrity.key_path.is_file():
            raise PermissionError("DPAPI kalit fayli topilmadi yoki xavfsiz manzilda emas.")
        # Kalitni ochib ko'rish uning joriy Windows foydalanuvchisida ishlashini tekshiradi.
        key_material = self.integrity._load_existing_key()
        key_blob = self.integrity.key_path.read_bytes()
        if has_reparse_component(self._event_guard_path) or not self._event_guard_path.is_file():
            raise PermissionError("Nazorat jurnalining alohida himoya belgisi topilmadi.")

        target.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(target.parent):
            raise PermissionError("Zaxira saqlanadigan jild maxsus yönaltirilgan manzilga almaştirildi.")

        with tempfile.TemporaryDirectory(prefix=".fim-secure-backup-", dir=target.parent) as work_name:
            work = Path(work_name)
            _restrict_acl(work)
            snapshot_db = work / "fim.db"
            snapshot_key = work / "security.key.dpapi"
            snapshot_guard = work / "fim.db.event.guard"

            # SQLite online backup WAL ichidagi tasdiqlangan tranzaksiyalarni ham oladi.
            with self._connect() as source, closing(sqlite3.connect(snapshot_db)) as backup:
                source.backup(backup)
                check = backup.execute("PRAGMA integrity_check").fetchone()
                if not check or str(check[0]).lower() != "ok":
                    raise sqlite3.DatabaseError("Zaxira ma'lumotlar bazasi SQLite yaxlitlik tekşiruvidan ötmadi.")

            _restrict_acl(snapshot_db)
            snapshot_database = Database(snapshot_db, integrity=self.integrity)
            snapshot_database._write_event_guard()
            if not snapshot_database.verify_baseline_integrity():
                raise PermissionError("Zaxira nusxasidagi etalon imzosi tasdiqlanmadi.")
            if not snapshot_database.verify_event_integrity():
                raise PermissionError("Zaxira nusxasidagi nazorat jurnali tasdiqlanmadi.")

            shutil.copyfile(self.integrity.key_path, snapshot_key)
            shutil.copyfile(self._event_guard_path, snapshot_guard)
            _restrict_acl(snapshot_key)
            _restrict_acl(snapshot_guard)
            if snapshot_key.read_bytes() != key_blob:
                raise PermissionError("Zaxira vaqtida DPAPI kalit fayli özgardi; arxiv yaratiş bekor qilindi.")
            if BaselineIntegrity(snapshot_key)._load_existing_key() != key_material:
                raise PermissionError("Zaxiradagi DPAPI kaliti asl kalit bilan mos kelmadi.")
            if not self.verify_baseline_integrity() or not self.verify_event_integrity():
                raise PermissionError("Zaxira tayyorlanayotgan vaqtda manba yaxlitligi özgardi.")

            entries = {
                "database/fim.db": snapshot_db,
                "security/security.key.dpapi": snapshot_key,
                "integrity/fim.db.event.guard": snapshot_guard,
            }
            file_hashes = {
                archive_name: _sha256_file(file_path)
                for archive_name, file_path in entries.items()
            }
            payload = {
                "format": "FIM-SECURE-BACKUP",
                "version": 1,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "original_database_path": str(self.database_path.resolve()),
                "original_key_path": str(self.integrity.key_path.resolve()),
                "key_protection": "Windows DPAPI — joriy foydalanuvçi",
                "files": file_hashes,
            }
            manifest = {
                "payload": payload,
                "signature": self.integrity.sign_payload(payload),
            }
            if self.integrity._load_existing_key() != key_material:
                raise PermissionError("Zaxira imzolanayotgan vaqtda DPAPI kaliti almaştirildi.")
            if not self.integrity.verify_payload(payload, manifest["signature"]):
                raise PermissionError("Zaxira tavsifining HMAC imzosi tasdiqlanmadi.")

            fd, temporary_name = tempfile.mkstemp(
                prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
            )
            os.close(fd)
            temporary_archive = Path(temporary_name)
            try:
                with zipfile.ZipFile(
                    temporary_archive, "w",
                    compression=zipfile.ZIP_DEFLATED,
                    compresslevel=6,
                ) as archive:
                    for archive_name, file_path in entries.items():
                        archive.write(file_path, arcname=archive_name)
                    archive.writestr(
                        "manifest.json",
                        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2),
                    )

                # Arxivni yakuniy manzilga o'tkazishdan oldin imzo va har bir fayl xeshini qayta tekshiramiz.
                with zipfile.ZipFile(temporary_archive, "r") as archive:
                    loaded = json.loads(archive.read("manifest.json").decode("utf-8"))
                    loaded_payload = loaded["payload"]
                    if not self.integrity.verify_payload(loaded_payload, str(loaded["signature"])):
                        raise PermissionError("Zaxira arxivining manifest imzosi notöğri.")
                    for archive_name, expected_hash in loaded_payload["files"].items():
                        digest = hashlib.sha256()
                        with archive.open(archive_name, "r") as stream:
                            while True:
                                chunk = stream.read(1024 * 1024)
                                if not chunk:
                                    break
                                digest.update(chunk)
                        if digest.hexdigest() != expected_hash:
                            raise OSError(f"Zaxira arxivida fayl xeşi mos emas: {archive_name}")

                with temporary_archive.open("rb+") as archive_stream:
                    archive_stream.flush()
                    os.fsync(archive_stream.fileno())
                _restrict_acl(temporary_archive)
                os.replace(temporary_archive, target)
                return target
            finally:
                temporary_archive.unlink(missing_ok=True)


    def verify_secure_backup_bundle(self, source: str | Path) -> dict[str, Any]:
        """Tashqi zaxira arxivining imzosi, tarkibi, DPAPI kaliti va ichki bazasini tekshiradi."""
        if os.name != "nt":
            raise OSError("Himoyalangan zaxirani tekşiriş Windows DPAPI bilan işlaydigan tizimda bajariladi.")
        archive_path = Path(os.path.abspath(os.path.expanduser(os.fspath(source))))
        if has_reparse_component(archive_path) or not archive_path.is_file():
            raise PermissionError("Zaxira arxivi mavjud emas yoki xavfsiz manzilda emas.")
        before = archive_path.stat()
        expected_entries = {
            "database/fim.db",
            "security/security.key.dpapi",
            "integrity/fim.db.event.guard",
            "manifest.json",
        }
        required_files = expected_entries - {"manifest.json"}

        # Kalitni arxivning o'zidan olamiz: joriy kalit yo'qolgan bo'lsa ham,
        # ayni Windows foydalanuvchisi DPAPI nusxasini tekshira oladi.
        with tempfile.TemporaryDirectory(prefix=".fim-verify-backup-") as work_name:
            work = Path(work_name)
            _restrict_acl(work)
            snapshot_db = work / "fim.db"
            snapshot_key = work / "security.key.dpapi"

            with zipfile.ZipFile(archive_path, "r") as archive:
                names = archive.namelist()
                if len(names) != len(set(names)) or set(names) != expected_entries:
                    raise ValueError("Zaxira arxivi tarkibi kutilgan tuzilişga mos emas.")
                manifest_info = archive.getinfo("manifest.json")
                key_info = archive.getinfo("security/security.key.dpapi")
                guard_info = archive.getinfo("integrity/fim.db.event.guard")
                if manifest_info.file_size > 1024 * 1024:
                    raise ValueError("Zaxira arxivi tavsifi ruxsat etilgan hajmdan katta.")
                if key_info.file_size > 64 * 1024 or guard_info.file_size > 1024 * 1024:
                    raise ValueError("Zaxira arxivining kalit yoki jurnal himoya fayli hajmi me'yordan katta.")
                with archive.open("security/security.key.dpapi", "r") as source_stream, snapshot_key.open("wb") as target_stream:
                    shutil.copyfileobj(source_stream, target_stream, length=64 * 1024)
                    target_stream.flush()
                    os.fsync(target_stream.fileno())
                _restrict_acl(snapshot_key)
                archived_integrity = BaselineIntegrity(snapshot_key)
                archived_integrity._load_existing_key()

                manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
                payload = manifest["payload"]
                signature = str(manifest["signature"])
                if payload.get("format") != "FIM-SECURE-BACKUP" or payload.get("version") != 1:
                    raise ValueError("Zaxira arxivi formati yoki talqini qöllab-quvvatlanmaydi.")
                if set(payload.get("files", {})) != required_files:
                    raise ValueError("Zaxira tavsifida kerakli fayllar röyxati töliq emas.")
                if not archived_integrity.verify_payload(payload, signature):
                    raise PermissionError("Zaxira arxivining HMAC imzosi notöğri yoki boşqa kalit bilan yaratilgan.")

                for entry_name, expected_digest in payload["files"].items():
                    digest = hashlib.sha256()
                    with archive.open(entry_name, "r") as stream:
                        while True:
                            chunk = stream.read(1024 * 1024)
                            if not chunk:
                                break
                            digest.update(chunk)
                    if digest.hexdigest() != str(expected_digest):
                        raise PermissionError(f"Zaxira arxividagi fayl xeşi mos emas: {entry_name}")

                guard = json.loads(archive.read("integrity/fim.db.event.guard").decode("utf-8"))
                guard_payload = {
                    "version": int(guard["version"]),
                    "database": str(guard["database"]),
                }
                if guard_payload["version"] != 1:
                    raise ValueError("Zaxira jurnalining himoya belgisi talqini noma'lum.")
                if guard_payload["database"] != str(payload["original_database_path"]):
                    raise PermissionError("Zaxira jurnali himoya belgisi asl ma'lumotlar bazasi manziliga mos emas.")
                if not archived_integrity.verify_payload(guard_payload, str(guard["signature"])):
                    raise PermissionError("Zaxira jurnalining alohida himoya belgisi notöğri.")

                with archive.open("database/fim.db", "r") as source_stream, snapshot_db.open("wb") as target_stream:
                    shutil.copyfileobj(source_stream, target_stream, length=1024 * 1024)
                    target_stream.flush()
                    os.fsync(target_stream.fileno())
                _restrict_acl(snapshot_db)
                snapshot_database = Database(snapshot_db, integrity=archived_integrity)
                snapshot_database._write_event_guard()
                if not snapshot_database.verify_baseline_integrity():
                    raise PermissionError("Arxivdagi ma'lumotlar bazasining etalon imzosi tasdiqlanmadi.")
                if not snapshot_database.verify_event_integrity():
                    raise PermissionError("Arxivdagi ma'lumotlar bazasining nazorat jurnali tasdiqlanmadi.")

        after = archive_path.stat()
        before_state = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        after_state = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if before_state != after_state:
            raise OSError("Tekşiriş vaqtida zaxira arxivi özgardi yoki almaştirildi.")
        return payload

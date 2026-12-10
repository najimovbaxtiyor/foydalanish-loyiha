"""Watchdog asosida fayl tizimi hodisalarini xavfsiz qayd etiş."""
from __future__ import annotations

import getpass
import socket
from collections import OrderedDict
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
from typing import Any, Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from fim_app.core.hash_engine import calculate_sha256, has_reparse_component
from fim_app.storage.database import Database

EventCallback = Callable[[dict[str, Any]], None]


class _Handler(FileSystemEventHandler):
    def __init__(self, owner: "FileMonitor") -> None:
        self.owner = owner

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner._queue("CREATED", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner._queue("MODIFIED", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            self.owner._deleted_directory(event.src_path)
        else:
            self.owner._deleted(event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            self.owner._moved_directory(event.src_path, event.dest_path)
        else:
            self.owner._moved(event.src_path, event.dest_path)


class FileMonitor:
    """Fayl hodisalarini qayd etadi; etalon xeşlarni avtomatik özgartirmaydi."""
    def __init__(
        self,
        directory: str | Path | None = None,
        database: Database | None = None,
        callback: EventCallback | None = None,
        debounce_seconds: float = 0.5,
        *,
        target_files=None,
    ) -> None:
        self.target_files: tuple[Path, ...] | None = None
        self._target_norms: set[str] = set()
        if target_files is not None:
            by_norm: dict[str, Path] = {}
            for raw in target_files:
                candidate = Path(os.path.abspath(os.path.expanduser(os.fspath(raw))))
                if not has_reparse_component(candidate):
                    candidate = candidate.resolve(strict=False)
                by_norm.setdefault(self._norm_key(candidate), candidate)
            if not by_norm:
                raise ValueError("Kuzatuv uçun kamida bitta fayl tanlanişi kerak")
            ordered = [by_norm[key] for key in sorted(by_norm)]
            self.target_files = tuple(ordered)
            self._target_norms = set(by_norm.keys())
            if directory is not None and str(directory).strip():
                self.directory = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
            else:
                try:
                    self.directory = Path(os.path.commonpath([str(p.parent) for p in ordered]))
                except ValueError:
                    self.directory = ordered[0].parent
        else:
            if directory is None or not str(directory).strip():
                raise ValueError("Kuzatiladigan jild yoki fayllar röyxati körsatilişi kerak")
            self.directory = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
        self.database, self.callback = database, callback
        self.debounce_seconds = max(0.1, debounce_seconds)
        self._observer: Observer | None = None
        self._timers: dict[str, threading.Timer] = {}
        self._lock = threading.RLock()
        self._closed = False
        self._last_seen_hashes: dict[str, str] = {}
        self._retry_counts: dict[str, int] = {}
        # Startup reconciliation va Watchdog bir hodisani parallel yuborishi mumkin.
        # Qisqa deduplikatsiya oynasi aynan bir xil audit hodisasini takror yozishni to'xtatadi.
        self._recent_events: OrderedDict[tuple[str, str, str | None], float] = OrderedDict()
        self._event_dedupe_window = max(1.0, self.debounce_seconds * 2)
        self._observer_context = self._build_observer_context()
        self._reconcile_cancel = threading.Event()
        self._process_cancel = threading.Event()
        self._reconcile_thread: threading.Thread | None = None
        self._max_pending_events = 256
        # Watchdog timer'lari faqat debounce qiladi; xeshlash cheklangan worker hovuzida.
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="fim-event")
        self._executor_shutdown = False
        self._processing_slots = threading.BoundedSemaphore(self._max_pending_events)
        self._active_jobs = 0
        self._overflow_reported = False
        self._recovery_thread: threading.Thread | None = None
        self._recovery_lock = threading.Lock()

    @staticmethod
    def _build_observer_context() -> str:
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USERNAME") or "noma'lum"
        try:
            host = socket.gethostname()
        except OSError:
            host = "noma'lum"
        user = str(user).replace("\n", " ").replace("\r", " ")[:128]
        host = str(host).replace("\n", " ").replace("\r", " ")[:128]
        return f"Kuzatuv muhiti: foydalanuvchi={user}; kompyuter={host}; PID={os.getpid()}"

    def start(self) -> None:
        if self.target_files is not None:
            watch_parents = sorted({p.parent for p in self.target_files}, key=str)
            for parent in watch_parents:
                if not parent.is_dir():
                    raise NotADirectoryError(f"Tanlangan fayl joylaşgan jild topilmadi: {parent}")
                if has_reparse_component(parent):
                    raise PermissionError(
                        f"Tanlangan fayl jildi ramziy havola yoki maxsus yönaltirilgan manzil orqali ötadi: {parent}"
                    )
            for target_file in self.target_files:
                if has_reparse_component(target_file):
                    raise PermissionError(
                        f"Tanlangan fayl ramziy havola yoki maxsus yönaltirilgan manzil: {target_file}"
                    )
            if self.database and not self.database.verify_baseline_integrity():
                raise PermissionError("Etalonning HMAC imzosi tekşiruvdan ötmadi. Kuzatuv işga tuşirilmadi.")
            if self.database and not self.database.verify_baseline_targets(self.target_files):
                raise PermissionError("Etalon boşqa fayllar röyxati yoki jildga tegişli. Şu fayllar uçun qayta etalon yarating.")
            if self.database and not self.database.verify_event_integrity():
                raise PermissionError("Nazorat jurnali yaxlitligi tasdiqlanmadi. Xavfsizlik sababli kuzatuv işga tuşirilmadi.")
        else:
            if not self.directory.is_dir():
                raise NotADirectoryError(f"Kuzatiladigan jild topilmadi: {self.directory}")
            if has_reparse_component(self.directory):
                raise PermissionError(
                    f"Kuzatiladigan asosiy jild yoki uning ota jildi ramziy havola yoki maxsus yönaltirilgan manzil orqali ötadi: {self.directory}"
                )
            if self.database and not self.database.verify_baseline_integrity():
                raise PermissionError("Etalonning HMAC imzosi tekşiruvdan ötmadi. Kuzatuv işga tuşirilmadi.")
            if self.database and not self.database.verify_baseline_root(self.directory):
                raise PermissionError("Etalon boşqa jildga tegişli yoki jild bilan boğlanmagan. Şu jild uçun qayta etalon yarating.")
            if self.database and not self.database.verify_event_integrity():
                raise PermissionError("Nazorat jurnali yaxlitligi tasdiqlanmadi. Xavfsizlik sababli kuzatuv işga tuşirilmadi.")
        with self._lock:
            if self._observer and self._observer.is_alive():
                return
            self._closed = False
            self._overflow_reported = False
            self._retry_counts.clear()
            self._process_cancel = threading.Event()
            if self._executor_shutdown:
                self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="fim-event")
                self._executor_shutdown = False
                self._processing_slots = threading.BoundedSemaphore(self._max_pending_events)
                self._active_jobs = 0
            observer = Observer()
            self._observer = observer
            try:
                handler = _Handler(self)
                if self.target_files is not None:
                    for parent in sorted({p.parent for p in self.target_files}, key=str):
                        observer.schedule(handler, str(parent), recursive=False)
                else:
                    observer.schedule(handler, str(self.directory), recursive=True)
                observer.start()
            except Exception:
                self._observer = None
                self._closed = True
                self._process_cancel.set()
                raise
        # Observer avval ishga tushadi, so'ng baseline bilan solishtiriladi:
        # skanerlash va kuzatuv orasidagi vaqt oralig'idagi o'zgarishlar ham topiladi.
        self._reconcile_cancel.clear()
        self._reconcile_thread = threading.Thread(target=self._reconcile_startup_state, name="fim-startup-reconcile", daemon=True)
        self._reconcile_thread.start()

    def stop(self) -> None:
        with self._lock:
            self._closed = True
            self._reconcile_cancel.set()
            self._process_cancel.set()
            timers, self._timers = list(self._timers.values()), {}
            observer, self._observer = self._observer, None
            reconcile_thread = self._reconcile_thread
            recovery_thread = self._recovery_thread
            self._reconcile_thread = None
        for timer in timers:
            timer.cancel()
        if observer:
            observer.stop()
            observer.join(timeout=5)
        if reconcile_thread and reconcile_thread.is_alive() and reconcile_thread is not threading.current_thread():
            reconcile_thread.join(timeout=5)
        if recovery_thread and recovery_thread.is_alive() and recovery_thread is not threading.current_thread():
            recovery_thread.join(timeout=5)
        with self._lock:
            if not self._executor_shutdown:
                self._executor_shutdown = True
                executor = self._executor
            else:
                executor = None
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=True)

    @staticmethod
    def _norm_key(path: str | Path) -> str:
        return os.path.normcase(os.path.abspath(os.fspath(path)))

    @staticmethod
    def _is_reparse_or_symlink(path: str | Path) -> bool:
        return has_reparse_component(path)

    def _path_is_within_root(self, path: str | Path) -> bool:
        """Symlinklarni yeçmasdan, hodisa yöli kuzatiladigan jild yoki tanlangan fayllar içida ekanini tekşiradi."""
        if self.target_files is not None:
            return self._norm_key(path) in self._target_norms
        candidate = os.path.abspath(os.fspath(path))
        root = os.path.abspath(str(self.directory))
        try:
            return os.path.normcase(os.path.commonpath((root, candidate))) == os.path.normcase(root) and os.path.normcase(candidate) != os.path.normcase(root)
        except ValueError:
            return False


    def _path_has_reparse_component(self, path: str | Path) -> bool:
        """Butun yöl, jumladan root va uning ota kataloglari reparse emasligini tekşiradi."""
        candidate = Path(os.path.abspath(os.fspath(path)))
        if not self._path_is_within_root(candidate):
            return True
        return self._is_reparse_or_symlink(candidate)

    def _queue(self, event_type: str, path: str, delay: float | None = None) -> None:
        key = os.path.abspath(os.fspath(path))
        if not self._path_is_within_root(key):
            return
        if self._path_has_reparse_component(key):
            self._record(
                "SECURITY_ERROR", key, None,
                details="Ramziy havola yoki Windows maxsus yönaltirilgan manzili aniqlandi; hodisa navbatga qöşilmadi",
            )
            return
        with self._lock:
            if self._closed:
                return
            old = self._timers.pop(key, None)
            if old:
                old.cancel()
            if len(self._timers) >= self._max_pending_events:
                if not self._overflow_reported:
                    self._overflow_reported = True
                    self._record("ERROR", str(self.directory), None, details=f"Kuzatuv navbati {self._max_pending_events} ta hodisa çegarasiga yetdi; navbat böşagaç avtomatik qayta soliştiriş boşlanadi")
                    self._schedule_overflow_recovery()
                return
            timer = threading.Timer(
                self.debounce_seconds if delay is None else max(0.1, delay),
                self._dispatch_process,
                args=(event_type, key),
            )
            timer.daemon = True
            self._timers[key] = timer
            timer.start()

    def _dispatch_process(self, event_type: str, path: str) -> None:
        """Hodisalarni çeklangan worker hovuziga uzatadi; thread böroniga yöl qöymaydi."""
        with self._lock:
            self._timers.pop(path, None)
            if self._closed:
                self._timers.pop(path, None)
                return
        slots = self._processing_slots
        if not slots.acquire(blocking=False):
            with self._lock:
                self._overflow_reported = True
            self._record(
                "ERROR", path, None,
                details="Xeşlaş işçi jarayon navbati töldi; navbat böşagaç töliq qayta soliştiriş bajariladi",
            )
            self._schedule_overflow_recovery()
            return
        try:
            with self._lock:
                if self._closed or self._executor_shutdown:
                    slots.release()
                    self._timers.pop(path, None)
                    return
                self._active_jobs += 1
                cancel_event = self._process_cancel
                future = self._executor.submit(self._process, event_type, path, cancel_event)
            future.add_done_callback(lambda _future, semaphore=slots: self._processing_finished(semaphore))
        except RuntimeError:
            with self._lock:
                self._active_jobs = max(0, self._active_jobs - 1)
            slots.release()
            with self._lock:
                self._timers.pop(path, None)
                self._overflow_reported = True
            self._schedule_overflow_recovery()

    def _processing_finished(self, semaphore: threading.BoundedSemaphore) -> None:
        with self._lock:
            self._active_jobs = max(0, self._active_jobs - 1)
        semaphore.release()

    def _reconcile_startup_state(self) -> None:
        # Overflow recovery must not enqueue the same first N files forever.
        direct_recovery = threading.current_thread() is self._recovery_thread
        if not self.database or not self._trusted(str(self.directory)):
            return
        try:
            baseline_rows = self.database.get_all_baseline()
            expected = {self._norm_key(row["path"]): (row["path"], row["sha256"]) for row in baseline_rows}
            if self.target_files is not None:
                from fim_app.core.scanner import scan_files_detailed
                current, errors = scan_files_detailed(self.target_files)
                current_norm = {self._norm_key(path): (path, digest) for path, digest in current.items()}
                error_norm = {
                    self._norm_key(err.path): (err.path, err.error, bool(getattr(err, "is_security_error", False)))
                    for err in errors
                }
                for norm_path in sorted(expected.keys() - current_norm.keys()):
                    if self._reconcile_cancel.is_set():
                        return
                    old_path, _old_digest = expected[norm_path]
                    target = Path(old_path)
                    if has_reparse_component(target):
                        self._record("SECURITY_ERROR", old_path, None,
                                     details="Tanlangan fayl ramziy havola yoki maxsus yönaltirilgan manzilga almaştirilgan")
                        continue
                    try:
                        target.lstat()
                    except FileNotFoundError:
                        self._deleted(old_path)
                    except OSError as exc:
                        self._record("ERROR", old_path, None, details=f"Boşlanğiç tekşiruv xatosi: {exc}")
                    else:
                        err_info = error_norm.get(norm_path)
                        evt_type = "SECURITY_ERROR" if (err_info and err_info[2]) else "ERROR"
                        self._record(evt_type, old_path, None,
                                     details=err_info[1] if err_info else "Faylni öqib bölmadi")
                for norm_path, (path, digest) in current_norm.items():
                    if self._reconcile_cancel.is_set():
                        return
                    expected_entry = expected.get(norm_path)
                    if expected_entry is None:
                        (self._process if direct_recovery else self._queue)("CREATED", path)
                    elif expected_entry[1] != digest:
                        (self._process if direct_recovery else self._queue)("MODIFIED", path)
                return

            from fim_app.core.scanner import scan_directory_detailed
            current, errors = scan_directory_detailed(self.directory)
            if errors:
                sec_errors = [err for err in errors if getattr(err, "is_security_error", False)]
                other_errors = [err for err in errors if not getattr(err, "is_security_error", False)]
                for err in sec_errors:
                    self._record("SECURITY_ERROR", err.path, None, details=err.error)
                if other_errors:
                    self._record("ERROR", str(self.directory), None,
                                 details=f"Boşlanğiç taqqoslaş töliq bajarilmadi: {len(other_errors)} ta skan xatosi")
                # Continue comparing successfully scanned files. Deletions are
                # unsafe to infer while any scan entry failed.
            current_norm = {self._norm_key(path): (path, digest) for path, digest in current.items()}
            for norm_path in (sorted(expected.keys() - current_norm.keys()) if not errors else []):
                if self._reconcile_cancel.is_set():
                    return
                old_path, _old_digest = expected[norm_path]
                self._deleted(old_path)
            for norm_path, (path, digest) in current_norm.items():
                if self._reconcile_cancel.is_set():
                    return
                expected_entry = expected.get(norm_path)
                if expected_entry is None:
                    (self._process if direct_recovery else self._queue)("CREATED", path)
                elif expected_entry[1] != digest:
                    (self._process if direct_recovery else self._queue)("MODIFIED", path)
        except (OSError, PermissionError, ValueError) as exc:
            self._record("ERROR", str(self.directory), None,
                         details=f"Boşlanğiç holatni taqqoslaşda xato: {exc}")
        finally:
            # Overflow holatini recovery worker boshqaradi; bu yerda erta tozalamaymiz.
            pass

    def _schedule_overflow_recovery(self) -> None:
        """Navbat böşagaç baseline bilan qayta soliştirib, tuşib qolgan hodisalarni topadi."""
        with self._recovery_lock:
            if self._recovery_thread and self._recovery_thread.is_alive():
                return
            self._recovery_thread = threading.Thread(
                target=self._recover_after_overflow,
                name="fim-overflow-recovery",
                daemon=True,
            )
            self._recovery_thread.start()

    def _recover_after_overflow(self) -> None:
        # Har bir qayta solishtirishdan oldin navbatning bo'shashini kutamiz.
        # Katta kataloglarda bir necha sikl kerak bo'lishi mumkin.
        while not self._reconcile_cancel.is_set():
            while not self._reconcile_cancel.is_set():
                with self._lock:
                    if self._closed:
                        return
                    pending = len(self._timers) + self._active_jobs
                    startup = self._reconcile_thread
                startup_running = bool(startup and startup.is_alive() and startup is not threading.current_thread())
                if pending <= max(1, self._max_pending_events // 4) and not startup_running:
                    break
                self._reconcile_cancel.wait(0.25)
            if self._reconcile_cancel.is_set():
                return
            with self._lock:
                self._overflow_reported = False
            self._record("INFO", str(self.directory), None,
                         details="Navbatdagi yuk kamaydi; ötkazib yuborilgan bölişi mumkin bölgan hodisalarni aniqlaş uçun qayta taqqoslaş boşlandi")
            self._reconcile_startup_state()
            with self._lock:
                if self._closed:
                    return
                if not self._overflow_reported:
                    return
            # Yana overflow bo'lgan bo'lsa, navbat pasayishini kutib qayta urinadi.

    def _halt_for_integrity_error(self, path: str) -> None:
        """Baseline buzilsa kuzatuvni töxtatadi; buzilgan etalondan foydalanmaydi."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._process_cancel.set()
            self._reconcile_cancel.set()
            timers, self._timers = list(self._timers.values()), {}
            observer = self._observer
        for timer in timers:
            timer.cancel()
        if observer:
            observer.stop()
        self._record("SECURITY_ERROR", path, None,
                     details="Etalonning HMAC imzosi tekşiruvdan ötmadi. Kuzatuv töxtatildi.")

    def _halt_for_journal_integrity_error(self) -> None:
        """Nazorat jurnali buzilsa, yangi fayl hodisalarini qayd etishni töxtatadi."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._process_cancel.set()
            self._reconcile_cancel.set()
            timers, self._timers = list(self._timers.values()), {}
            observer = self._observer
        for timer in timers:
            timer.cancel()
        if observer:
            observer.stop()

    def _trusted(self, path: str) -> bool:
        if self.database and not self.database.verify_baseline_integrity():
            self._halt_for_integrity_error(path)
            return False
        return True

    def _process(
        self, event_type: str, path: str,
        cancel_event: threading.Event | None = None,
    ) -> None:
        cancel_event = cancel_event or self._process_cancel
        if cancel_event.is_set():
            return
        with self._lock:
            self._timers.pop(path, None)
            if self._closed:
                return
        if not self._trusted(path):
            return
        target = Path(path)
        try:
            if self._path_has_reparse_component(target):
                self._record("SECURITY_ERROR", path, None,
                             details="Ramziy havola yoki Windows maxsus yönaltirilgan manzili aniqlandi; fayl mazmuni öqilmadi")
                return
            previous = None
            stable_checks = 0
            is_stable = False
            for _ in range(120):
                stat = target.stat()
                current = (stat.st_size, stat.st_mtime_ns)
                stable_checks = stable_checks + 1 if current == previous else 0
                if stable_checks >= 2:
                    is_stable = True
                    break
                previous = current
                if cancel_event.wait(0.25):
                    return
            if not is_stable:
                norm_path = self._norm_key(path)
                with self._lock:
                    attempt = self._retry_counts.get(norm_path, 0) + 1
                    self._retry_counts[norm_path] = attempt
                if attempt <= 3:
                    self._record("RETRY", path, None, details=f"Fayl özgarmas holatga kelmadi; {attempt}-marta qayta uriniş rejalaştirildi")
                    self._queue(event_type, path, delay=min(2 ** attempt, 8))
                else:
                    with self._lock:
                        self._retry_counts.pop(norm_path, None)
                    self._record("ERROR", path, None, details="Fayl 4 marta urinişdan keyin ham 30 soniya içida özgarmas holatga kelmadi")
                return
            # Hashlashdan oldin va keyin ota kataloglarni qayta tekshirish
            # symlink/reparse almashtirish poygasi oynasini qisqartiradi.
            if self._path_has_reparse_component(target):
                self._record("SECURITY_ERROR", path, None,
                             details="Xeşlaşdan oldin ramziy havola yoki maxsus yönaltirilgan manzil paydo böldi; mazmun öqilmadi")
                return
            before_hash = target.stat()
            digest = calculate_sha256(target)
            after_hash = target.stat()
            if self._path_has_reparse_component(target):
                self._record("SECURITY_ERROR", path, None,
                             details="Xeşlaş davomida ramziy havola yoki maxsus yönaltirilgan manzil aniqlandi; natija qabul qilinmadi")
                return
            if (before_hash.st_dev, before_hash.st_ino, before_hash.st_size, before_hash.st_mtime_ns) != (after_hash.st_dev, after_hash.st_ino, after_hash.st_size, after_hash.st_mtime_ns):
                norm_path = self._norm_key(path)
                with self._lock:
                    attempt = self._retry_counts.get(norm_path, 0) + 1
                    self._retry_counts[norm_path] = attempt
                if attempt <= 3:
                    self._queue(event_type, path, delay=min(2 ** attempt, 8))
                else:
                    with self._lock:
                        self._retry_counts.pop(norm_path, None)
                    self._record("ERROR", path, None, details="Fayl xeşlaş vaqtida özgardi; qayta urinişlar yakunlandi")
                return
            with self._lock:
                self._retry_counts.pop(self._norm_key(path), None)
            baseline = self.database.get_baseline(path) if self.database else None
            norm_path = self._norm_key(path)
            with self._lock:
                old_hash = self._last_seen_hashes.get(norm_path, baseline["sha256"] if baseline else None)
                if old_hash == digest:
                    return
                self._last_seen_hashes[norm_path] = digest
            self._record("MODIFIED" if old_hash else "CREATED", path, digest, old_hash)
        except PermissionError as exc:
            if self.database and not self.database.verify_baseline_integrity():
                self._halt_for_integrity_error(path)
            else:
                self._record("ERROR", path, None, details=f"Faylga kiriş ruxsati mavjud emas: {exc}")
        except FileNotFoundError:
            self._deleted(path)
        except OSError as exc:
            if isinstance(exc, FileNotFoundError):
                self._deleted(path)
                return
            norm_path = self._norm_key(path)
            with self._lock:
                attempt = self._retry_counts.get(norm_path, 0) + 1
                self._retry_counts[norm_path] = attempt
            if attempt <= 3 and Path(path).exists():
                self._record("RETRY", path, None,
                             details=f"Fayl xeşini hisoblaşdagi vaqtinçalik xato; {attempt}-qayta uriniş: {exc}")
                self._queue(event_type, path, delay=min(2 ** attempt, 8))
            else:
                with self._lock:
                    self._retry_counts.pop(norm_path, None)
                self._record("ERROR", path, None, details=str(exc))

    def _deleted(self, path: str) -> None:
        resolved = os.path.abspath(os.fspath(path))
        if not self._path_is_within_root(resolved):
            return
        norm_resolved = self._norm_key(resolved)
        with self._lock:
            self._retry_counts.pop(norm_resolved, None)
            old = self._last_seen_hashes.pop(norm_resolved, None)
        if not self._trusted(resolved):
            return
        try:
            baseline = self.database.get_baseline(resolved) if self.database else None
        except PermissionError:
            self._halt_for_integrity_error(resolved)
            return
        old = old or (baseline["sha256"] if baseline else None)
        # Muhim: o'chirilgan faylning baseline yozuvi saqlanadi.
        # Aks holda o'chirish hodisasi keyingi tekshiruvlardan yashirinib qoladi.
        self._record("DELETED", resolved, None, old)

    def _paths_under(self, directory: str) -> list[str]:
        if not self.database:
            return []
        root = os.path.normcase(os.path.abspath(os.fspath(directory)))
        matches = []
        for row in self.database.get_all_baseline():
            stored_path = os.path.abspath(os.fspath(row["path"]))
            candidate = os.path.normcase(stored_path)
            try:
                common = os.path.normcase(os.path.commonpath((root, candidate)))
                if common == root and candidate != root:
                    matches.append(stored_path)
            except ValueError:
                continue
        return sorted(matches)

    def _deleted_directory(self, directory: str) -> None:
        normalized = os.path.abspath(os.fspath(directory))
        if self.target_files is not None:
            if not self._trusted(normalized):
                return
            matched = [p for p in self._paths_under(normalized) if self._norm_key(p) in self._target_norms]
            if not matched:
                return
            for path in matched:
                self._deleted(path)
            self._record("DIRECTORY_DELETED", normalized, None,
                         details="Kuzatilayotgan fayllar joylaşgan jild öçirildi")
            return
        if not self._path_is_within_root(normalized) or not self._trusted(normalized):
            return
        for path in self._paths_under(normalized):
            self._deleted(path)
        self._record("DIRECTORY_DELETED", normalized, None,
                     details="Içki jild va undagi etalon fayllari öçirilgan deb qayd etildi")

    def _moved_directory(self, source: str, destination: str) -> None:
        src_path = os.path.abspath(os.fspath(source))
        dst_root = Path(os.path.abspath(os.fspath(destination)))
        if self.target_files is not None:
            if not self._trusted(src_path):
                return
            src_root = Path(src_path)
            matched = [p for p in self._paths_under(str(src_root)) if self._norm_key(p) in self._target_norms]
            if not matched:
                return
            for old_path in matched:
                try:
                    relative = Path(os.path.relpath(old_path, src_root))
                    new_path = dst_root / relative
                except ValueError:
                    continue
                self._moved(old_path, str(new_path))
            self._record("DIRECTORY_MOVED", str(src_root), None,
                         details=f"Kuzatilayotgan fayllar jildi köçirildi: {dst_root}")
            return

        source_inside = self._path_is_within_root(src_path)
        destination_inside = self._path_is_within_root(dst_root)

        # Tashqi katalog root ichiga ko'chirilsa, OS faqat directory move hodisasini
        # yuborishi mumkin. Yangi subtree'ni skan qilib, har bir faylni navbatga qo'shamiz.
        if not source_inside and destination_inside:
            if not self._trusted(str(dst_root)):
                return
            try:
                if self._path_has_reparse_component(dst_root):
                    self._record("SECURITY_ERROR", str(dst_root), None,
                                 details="Asosiy jild içiga köçirilgan jild ramziy havola yoki maxsus yönaltirilgan manzil; tekşiriş rad etildi")
                    return
                from fim_app.core.scanner import scan_directory_detailed
                current, errors = scan_directory_detailed(dst_root)
                if errors:
                    sec_errors = [err for err in errors if getattr(err, "is_security_error", False)]
                    other_errors = [err for err in errors if not getattr(err, "is_security_error", False)]
                    for err in sec_errors:
                        self._record("SECURITY_ERROR", err.path, None, details=err.error)
                    if other_errors:
                        self._record("ERROR", str(dst_root), None,
                                     details=f"Köçirilgan jildni töliq tekşirib bölmadi: {len(other_errors)} ta xato")
                    return
                for path in current:
                    self._queue("CREATED", path)
                self._record("DIRECTORY_MOVED", str(dst_root), None,
                             details=f"Taşqi jild kuzatiladigan asosiy jild içiga köçirildi: {src_path}")
            except (OSError, ValueError) as exc:
                self._record("ERROR", str(dst_root), None,
                             details=f"Köçirilgan jildni tekşirişda xato: {exc}")
            return

        if not source_inside or not self._trusted(src_path):
            return
        src_root = Path(src_path)
        for old_path in self._paths_under(str(src_root)):
            try:
                relative = Path(os.path.relpath(old_path, src_root))
                new_path = dst_root / relative
            except ValueError:
                continue
            self._moved(old_path, str(new_path))
        self._record("DIRECTORY_MOVED", str(src_root), None,
                     details=f"Yangi jild manzili: {dst_root}")

    def _moved(self, source: str, destination: str) -> None:
        cancel_event = self._process_cancel
        if cancel_event.is_set():
            return
        src = os.path.abspath(os.fspath(source))
        dst = os.path.abspath(os.fspath(destination))
        if not self._path_is_within_root(src):
            if self._path_is_within_root(dst):
                self._queue("CREATED", dst)
            return
        norm_src = self._norm_key(src)
        norm_dst = self._norm_key(dst)
        with self._lock:
            self._retry_counts.pop(norm_src, None)
            old = self._last_seen_hashes.pop(norm_src, None)
        if not self._trusted(src):
            return
        try:
            baseline = self.database.get_baseline(src) if self.database else None
        except PermissionError:
            self._halt_for_integrity_error(src)
            return
        old = old or (baseline["sha256"] if baseline else None)
        # Eski manzil baseline'da qoladi: ko'chirish ham yaxlitlik buzilishi hisoblanadi.
        new_hash = None
        try:
            destination = Path(dst)
            if self._path_is_within_root(dst) and destination.is_file():
                if self._path_has_reparse_component(destination):
                    self._record("SECURITY_ERROR", dst, None,
                                 details="Köçirilgan fayl ramziy havola yoki maxsus yönaltirilgan manzil; mazmuni öqilmadi")
                    return
                previous_state = None
                stable = False
                for _ in range(120):
                    stat = destination.stat()
                    state = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
                    if state == previous_state:
                        stable = True
                        break
                    previous_state = state
                    if cancel_event.wait(0.25):
                        return
                if not stable:
                    self._queue("CREATED", dst, delay=2)
                    self._record("MOVED_PENDING", src, None, old,
                                 details=f"Köçirilgan fayl hali özgarmas holatga kelmagan: {dst}")
                    return
                # Destination yo'li xeshlashdan oldin ham, keyin ham tekshiriladi:
                # ko'chirish hodisasidan keyin symlink/junction bilan almashtirishni rad etamiz.
                if self._path_has_reparse_component(destination):
                    self._record("SECURITY_ERROR", dst, None,
                                 details="Xeşlaşdan oldin ramziy havola yoki maxsus yönaltirilgan manzil aniqlandi; köçirilgan fayl öqilmadi")
                    return
                before = destination.stat()
                new_hash = calculate_sha256(destination)
                after = destination.stat()
                if self._path_has_reparse_component(destination):
                    self._record("SECURITY_ERROR", dst, None,
                                 details="Xeşlaş davomida ramziy havola yoki maxsus yönaltirilgan manzil aniqlandi; natija qabul qilinmadi")
                    return
                if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                    self._queue("CREATED", dst, delay=2)
                    self._record("MOVED_PENDING", src, None, old,
                                 details=f"Xeşlaş vaqtida özgardi; qayta tekşiriladi: {dst}")
                    return
                with self._lock:
                    self._last_seen_hashes[norm_dst] = new_hash
        except OSError as exc:
            self._record("ERROR", dst, None, old, details=f"Köçirilgan fayl xeşini hisoblaşda xato: {exc}")
        self._record("MOVED", src, new_hash, old, details=f"Yangi manzil: {dst}")

    def _record(self, event_type: str, path: str, new_hash: str | None,
                old_hash: str | None = None, details: str | None = None) -> None:
        # Directory-level Watchdog events va reconciliation child events bir xil
        # fayl hodisasini alohida yuborishi mumkin. Faqat aynan bir xil operatsiyani
        # qisqa vaqt ichida bitta audit yozuviga birlashtiramiz.
        deduplicated_types = {"DELETED", "MOVED", "DIRECTORY_DELETED", "DIRECTORY_MOVED"}
        if event_type in deduplicated_types:
            normalized_path = os.path.normcase(os.path.abspath(os.fspath(path)))
            key = (event_type, normalized_path, details)
            now = time.monotonic()
            with self._lock:
                previous = self._recent_events.get(key)
                if previous is not None and now - previous < self._event_dedupe_window:
                    self._recent_events.move_to_end(key)
                    return
                self._recent_events[key] = now
                self._recent_events.move_to_end(key)
                while len(self._recent_events) > 2048:
                    self._recent_events.popitem(last=False)
                cutoff = now - self._event_dedupe_window
                while self._recent_events:
                    _old_key, seen = next(iter(self._recent_events.items()))
                    if seen >= cutoff:
                        break
                    self._recent_events.popitem(last=False)
        # Bu maydon hodisani kuzatgan dastur jarayonini qayd etadi; faylni o'zgartirgan
        # tashqi jarayonni Windows audit sozlamalarisiz ishonchli aniqlab bo'lmaydi.
        audit_details = (f"{details}\n" if details else "") + self._observer_context
        payload: dict[str, Any] = {
            "event_type": event_type,
            "path": path,
            "old_sha256": old_hash,
            "new_sha256": new_hash,
            "details": audit_details,
        }
        if self.database:
            try:
                event_id = self.database.add_event(event_type, path, old_hash, new_hash, audit_details)
                payload["id"] = event_id
            except Exception as exc:
                payload["details"] = f"{details or ''} | Jurnalga yoziş xatosi: {exc}".strip()
                try:
                    journal_trusted = self.database.verify_event_integrity()
                except Exception:
                    journal_trusted = False
                if not journal_trusted:
                    payload["event_type"] = "JOURNAL_INTEGRITY_ERROR"
                    payload["details"] = (
                        "Nazorat jurnali yaxlitligi buzilgan yoki tekşiruvdan ötmadi. "
                        "Kuzatuv xavfsizlik sababli töxtatildi. " + payload["details"]
                    )
                    self._halt_for_journal_integrity_error()
        if self.callback:
            try:
                self.callback(payload)
            except Exception:
                pass

"""Kataloglarni xatolarga çidamli va linklardan himoyalangan rekursiv skanerlaş."""
from __future__ import annotations

import os
import stat as stat_module
import time
from pathlib import Path
from typing import NamedTuple

from fim_app.core.hash_engine import calculate_sha256, has_reparse_component


class ScanError(NamedTuple):
    path: str
    error: str
    is_security_error: bool = False


def _is_link_or_reparse(path: Path) -> bool:
    """Symlink, junction va boşqa Windows reparse-point obyektlarini aniqlaydi."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if os.path.islink(path):
        return True
    if getattr(info, "st_file_attributes", 0) & 0x400:
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def _describe_link_or_reparse(path: Path, *, is_dir_entry: bool | None = None) -> str | None:
    """Symlink, katalog havolasi, junction yoki reparse-point turini aniq izohlaydi."""
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return "Windows ulaniş jildi (junction) xavfsizlik sababli rad etildi"
    try:
        info = path.lstat()
    except FileNotFoundError:
        if has_reparse_component(path.parent):
            return "Ota katalogda ramziy havola yoki maxsus yönaltirilgan manzil aniqlandi"
        return None
    if stat_module.S_ISLNK(info.st_mode) or os.path.islink(path):
        points_to_dir = bool(is_dir_entry)
        if is_dir_entry is None:
            try:
                points_to_dir = path.is_dir()
            except OSError:
                points_to_dir = False
        if points_to_dir:
            return "Ramziy katalog havolasi (directory symlink) xavfsizlik sababli rad etildi"
        return "Ramziy fayl havolasi (symlink) xavfsizlik sababli rad etildi"
    if getattr(info, "st_file_attributes", 0) & 0x400:
        return "Windows maxsus yönaltirilgan nuqta (reparse-point) xavfsizlik sababli rad etildi"
    if has_reparse_component(path):
        return "Ota katalogda ramziy havola yoki maxsus yönaltirilgan manzil aniqlandi"
    return None


def _is_security_error_message(message: str) -> bool:
    lowered = str(message or "").lower()
    return any(
        token in lowered
        for token in ("havola", "junction", "ulaniş", "reparse", "yönaltirilgan", "yo‘naltirilgan", "symlink")
    )


def scan_directory(
    directory: str | Path, *, follow_symlinks: bool = False, chunk_size: int = 1024 * 1024
) -> dict[str, str]:
    """Faqat töliq skan muvaffaqiyatli bölsa {absolyut_yöl: SHA-256} qaytaradi."""
    results, errors = scan_directory_detailed(
        directory, follow_symlinks=follow_symlinks, chunk_size=chunk_size
    )
    if errors:
        preview = "; ".join(f"{item.path}: {item.error}" for item in errors[:5])
        suffix = f"; yana {len(errors) - 5} ta xato" if len(errors) > 5 else ""
        raise OSError(f"Jildni töliq tekşiriş bajarilmadi: {preview}{suffix}")
    return results


def _stable_sha256(path: Path, attempts: int = 3, chunk_size: int = 1024 * 1024) -> str:
    """Fayl identifikatori, metadata va yöl xavfsizligini xeşlaş oldi/keyin tekşiradi."""
    if attempts < 1:
        raise ValueError("Qayta urinişlar soni kamida 1 bölişi kerak")
    if chunk_size < 1:
        raise ValueError("Bölak hajmi kamida 1 bayt bölişi kerak")
    last_error: OSError | None = None
    for attempt in range(attempts):
        try:
            if has_reparse_component(path):
                raise OSError(f"Ramziy havola yoki maxsus yönaltirilgan manzil rad etildi: {path}")
            before = path.stat()
            digest = (
                calculate_sha256(path)
                if chunk_size == 1024 * 1024
                else calculate_sha256(path, chunk_size=chunk_size)
            )
            if has_reparse_component(path):
                raise OSError(f"Xeşlaş davomida manzil ramziy havola yoki maxsus yönaltirilgan manzil bilan almaştirildi: {path}")
            after = path.stat()
            identity_before = (before.st_dev, before.st_ino, before.st_size,
                               before.st_mtime_ns, before.st_ctime_ns)
            identity_after = (after.st_dev, after.st_ino, after.st_size,
                              after.st_mtime_ns, after.st_ctime_ns)
            if identity_before == identity_after:
                return digest
            last_error = OSError(f"Fayl xeşlaş vaqtida özgardi: {path}")
        except OSError as exc:
            last_error = exc
        if attempt + 1 < attempts:
            time.sleep(0.1 * (attempt + 1))
    raise last_error or OSError(f"Faylni barqaror xeşlab bölmadi: {path}")


def scan_directory_detailed(
    directory: str | Path, *, follow_symlinks: bool = False, chunk_size: int = 1024 * 1024
) -> tuple[dict[str, str], list[ScanError]]:
    """Xeşlar va öqib bölmagan fayllar xatolarini qaytaradi.

    Symlink/junction böylab yuriş xavfsizlik sababli qöllab-quvvatlanmaydi.
    follow_symlinks=True aniq ValueError bilan rad etiladi.
    """
    if follow_symlinks:
        raise ValueError(
            "Xavfsizlik sababli symlink/junction böylab skanerlaş qöllab-quvvatlanmaydi"
        )
    if chunk_size < 1:
        raise ValueError("Bölak hajmi kamida 1 bayt bölişi kerak")
    root = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if not root.exists():
        raise FileNotFoundError(f"Jild topilmadi: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Katalog emas: {root}")
    if not follow_symlinks and has_reparse_component(root):
        raise OSError(f"Kuzatuvning asosiy jildi ramziy havola yoki maxsus yönaltirilgan manzil bölişi mumkin emas: {root}")
    # Reparse-point yo'qligi tasdiqlangach, Windows 8.3 qisqa yo'llarini (RUNNER~1 kabi)
    # uzun shaklga keltirish uchun rootni bir marta resolve() qilamiz va yana tekshiramiz.
    root = root.resolve(strict=True)
    if not follow_symlinks and has_reparse_component(root):
        raise OSError(f"Kuzatuvning asosiy jildi ramziy havola yoki maxsus yönaltirilgan manzil bölişi mumkin emas: {root}")

    results: dict[str, str] = {}
    errors: list[ScanError] = []

    def on_walk_error(error: OSError) -> None:
        errors.append(ScanError(str(error.filename or root), str(error)))

    for current, dirs, names in os.walk(
        root, topdown=True, onerror=on_walk_error, followlinks=False
    ):
        safe_dirs: list[str] = []
        for name in sorted(dirs):
            candidate = Path(current) / name
            try:
                reason = _describe_link_or_reparse(candidate, is_dir_entry=True)
                if reason is not None:
                    errors.append(ScanError(str(candidate), reason, is_security_error=True))
                else:
                    safe_dirs.append(name)
            except OSError as exc:
                errors.append(ScanError(str(candidate), str(exc), is_security_error=_is_security_error_message(str(exc))))
        dirs[:] = safe_dirs

        for name in sorted(names):
            path = Path(current) / name
            try:
                reason = _describe_link_or_reparse(path, is_dir_entry=False)
                if reason is not None:
                    errors.append(ScanError(str(path), reason, is_security_error=True))
                    continue
                if path.is_file():
                    digest = _stable_sha256(path, chunk_size=chunk_size)
                    # resolve() ishlatilmaydi: symlink yo'nalishini skanerlashdan keyin
                    # qayta yechib, boshqa fayl yo'lini baseline'ga yozib qo'ymaslik uchun.
                    results[os.path.abspath(os.fspath(path))] = digest
            except OSError as exc:
                errors.append(ScanError(str(path), str(exc), is_security_error=_is_security_error_message(str(exc))))
    return results, errors


def scan_files(
    file_paths: object, *, follow_symlinks: bool = False, chunk_size: int = 1024 * 1024
) -> dict[str, str]:
    """Tanlangan alohida fayllar uchun {absolyut_yöl: SHA-256} qaytaradi."""
    results, errors = scan_files_detailed(
        file_paths, follow_symlinks=follow_symlinks, chunk_size=chunk_size
    )
    if errors:
        preview = "; ".join(f"{item.path}: {item.error}" for item in errors[:5])
        suffix = f"; yana {len(errors) - 5} ta xato" if len(errors) > 5 else ""
        raise OSError(f"Tanlangan fayllarni töliq tekşiriş bajarilmadi: {preview}{suffix}")
    return results


def scan_files_detailed(
    file_paths: object, *, follow_symlinks: bool = False, chunk_size: int = 1024 * 1024
) -> tuple[dict[str, str], list[ScanError]]:
    """Tanlangan bitta yoki bir neçta faylni linklardan himoyalangan holda xeşlaydi."""
    if follow_symlinks:
        raise ValueError(
            "Xavfsizlik sababli symlink/junction böylab skanerlaş qöllab-quvvatlanmaydi"
        )
    if chunk_size < 1:
        raise ValueError("Bölak hajmi kamida 1 bayt bölişi kerak")

    raw_items = list(file_paths)  # type: ignore[arg-type]
    if not raw_items:
        raise ValueError("Kamida bitta fayl tanlanişi kerak")

    results: dict[str, str] = {}
    errors: list[ScanError] = []
    seen_norms: set[str] = set()

    for raw in raw_items:
        candidate = Path(os.path.abspath(os.path.expanduser(os.fspath(raw))))
        norm_raw = os.path.normcase(str(candidate))
        if norm_raw in seen_norms:
            continue
        try:
            reason = _describe_link_or_reparse(candidate)
            if reason is not None:
                seen_norms.add(norm_raw)
                errors.append(ScanError(str(candidate), reason, is_security_error=True))
                continue
            resolved = candidate.resolve(strict=False)
            norm_resolved = os.path.normcase(str(resolved))
            if norm_resolved in seen_norms:
                continue
            seen_norms.add(norm_raw)
            seen_norms.add(norm_resolved)
            if not resolved.exists():
                errors.append(ScanError(str(resolved), f"Fayl topilmadi: {resolved}"))
                continue
            if not resolved.is_file():
                errors.append(ScanError(str(resolved), f"Körsatilgan manzil oddiy fayl emas: {resolved}"))
                continue
            digest = _stable_sha256(resolved, chunk_size=chunk_size)
            results[os.path.abspath(os.fspath(resolved))] = digest
        except OSError as exc:
            seen_norms.add(norm_raw)
            errors.append(ScanError(str(candidate), str(exc), is_security_error=_is_security_error_message(str(exc))))

    return results, errors


STATUS_INTACT = "Yaxlit"
STATUS_MODIFIED = "O‘zgargan"
STATUS_DELETED = "O‘chirilgan"
STATUS_NEW = "Yangi"
STATUS_UNREADABLE = "Tekshirib bo‘lmadi"


class IntegrityFinding(NamedTuple):
    path: str
    name: str
    status: str
    tag: str
    expected_sha256: str | None
    actual_sha256: str | None
    size: int
    updated_at: str
    details: str
    is_security_error: bool = False


def verify_integrity_against_baseline(
    database,
    *,
    chunk_size: int = 1024 * 1024,
) -> list[IntegrityFinding]:
    """Bazadagi etalonni diskdagi haqiqiy holat bilan solishtirib, 5 xil holatni aniqlaydi."""
    rows = database.get_all_baseline()
    scope_type, scope_value = database.get_baseline_scope()

    baseline_by_norm: dict[str, dict] = {}
    for row in rows:
        norm = os.path.normcase(os.path.abspath(os.path.expanduser(str(row["path"]))))
        baseline_by_norm[norm] = row

    findings: list[IntegrityFinding] = []
    handled_norms: set[str] = set()

    if scope_type == "folder" and scope_value:
        scanned_by_norm: dict[str, tuple[str, str]] = {}
        error_by_norm: dict[str, tuple[str, str, bool]] = {}
        root_error: str | None = None
        root_missing = False
        try:
            current_hashes, scan_errors = scan_directory_detailed(scope_value, chunk_size=chunk_size)
            for path_str, digest in current_hashes.items():
                scanned_by_norm[os.path.normcase(os.path.abspath(path_str))] = (path_str, digest)
            for err in scan_errors:
                error_by_norm[os.path.normcase(os.path.abspath(err.path))] = (
                    err.path,
                    err.error,
                    bool(getattr(err, "is_security_error", False)),
                )
        except FileNotFoundError:
            root_missing = True
        except OSError as exc:
            root_error = str(exc)

        for norm, row in baseline_by_norm.items():
            handled_norms.add(norm)
            path_str = str(row["path"])
            name = Path(path_str).name or path_str
            expected = str(row["sha256"])
            size = int(row.get("size") or 0)
            updated_at = str(row.get("updated_at") or "—")

            if root_missing:
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_DELETED, "missing",
                    expected, None, size, updated_at, "Asosiy etalon jildi diskda topilmadi",
                ))
                continue
            if root_error is not None:
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_UNREADABLE, "changed",
                    expected, None, size, updated_at, root_error,
                    is_security_error=("havola" in root_error.lower() or "yönaltirilgan" in root_error.lower()),
                ))
                continue

            if norm in scanned_by_norm:
                _p, actual = scanned_by_norm[norm]
                if actual == expected:
                    findings.append(IntegrityFinding(
                        path_str, name, STATUS_INTACT, "ok",
                        expected, actual, size, updated_at, "O‘zgarish aniqlanmadi",
                    ))
                else:
                    findings.append(IntegrityFinding(
                        path_str, name, STATUS_MODIFIED, "changed",
                        expected, actual, size, updated_at, "SHA-256 xesh etalon bilan mos emas",
                    ))
            elif norm in error_by_norm:
                _p, err_msg, err_sec = error_by_norm[norm]
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_UNREADABLE, "changed",
                    expected, None, size, updated_at, err_msg,
                    is_security_error=err_sec,
                ))
            else:
                target = Path(path_str)
                try:
                    info = target.lstat()
                except FileNotFoundError:
                    findings.append(IntegrityFinding(
                        path_str, name, STATUS_DELETED, "missing",
                        expected, None, size, updated_at, "Etalondagi fayl diskda topilmadi",
                    ))
                    continue
                except OSError as exc:
                    findings.append(IntegrityFinding(
                        path_str, name, STATUS_UNREADABLE, "changed",
                        expected, None, size, updated_at, str(exc),
                    ))
                    continue
                if _is_link_or_reparse(target) or has_reparse_component(target):
                    findings.append(IntegrityFinding(
                        path_str, name, STATUS_UNREADABLE, "changed",
                        expected, None, size, updated_at,
                        "Ramziy havola yoki maxsus yönaltirilgan manzil aniqlandi",
                        is_security_error=True,
                    ))
                else:
                    try:
                        actual = _stable_sha256(target, chunk_size=chunk_size)
                        if actual == expected:
                            findings.append(IntegrityFinding(
                                path_str, name, STATUS_INTACT, "ok",
                                expected, actual, size, updated_at, "O‘zgarish aniqlanmadi",
                            ))
                        else:
                            findings.append(IntegrityFinding(
                                path_str, name, STATUS_MODIFIED, "changed",
                                expected, actual, size, updated_at, "SHA-256 xesh etalon bilan mos emas",
                            ))
                    except OSError as exc:
                        findings.append(IntegrityFinding(
                            path_str, name, STATUS_UNREADABLE, "changed",
                            expected, None, size, updated_at, str(exc),
                        ))

        for norm in sorted(scanned_by_norm.keys() - handled_norms):
            new_path, actual = scanned_by_norm[norm]
            new_name = Path(new_path).name or new_path
            try:
                new_size = Path(new_path).stat().st_size
            except OSError:
                new_size = 0
            findings.append(IntegrityFinding(
                new_path, new_name, STATUS_NEW, "new",
                None, actual, new_size, "Yangi fayl",
                "Etalonda mavjud bo‘lmagan yangi fayl aniqlandi",
            ))

        for norm in sorted(error_by_norm.keys() - handled_norms):
            err_path, err_msg, err_sec = error_by_norm[norm]
            err_target = Path(err_path)
            if not err_sec and err_target.is_dir():
                continue
            err_name = err_target.name or err_path
            findings.append(IntegrityFinding(
                err_path, err_name, STATUS_UNREADABLE, "changed",
                None, None, 0, "—", err_msg,
                is_security_error=err_sec,
            ))
        return findings

    # "files" scope or legacy unbound baseline rows
    target_candidates: dict[str, str] = {
        norm: str(row["path"]) for norm, row in baseline_by_norm.items()
    }
    if scope_type == "files" and scope_value:
        for item in scope_value:
            norm = os.path.normcase(os.path.abspath(os.path.expanduser(str(item))))
            target_candidates.setdefault(norm, str(item))

    for norm in sorted(target_candidates):
        path_str = target_candidates[norm]
        row = baseline_by_norm.get(norm)
        expected = str(row["sha256"]) if row else None
        size = int(row.get("size") or 0) if row else 0
        updated_at = str(row.get("updated_at") or "—") if row else "Yangi fayl"
        target = Path(path_str)
        name = target.name or path_str
        try:
            try:
                _info = target.lstat()
            except FileNotFoundError:
                if row is not None:
                    findings.append(IntegrityFinding(
                        path_str, name, STATUS_DELETED, "missing",
                        expected, None, size, updated_at,
                        "Etalondagi fayl diskda topilmadi",
                    ))
                continue
            if _is_link_or_reparse(target) or has_reparse_component(target):
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_UNREADABLE, "changed",
                    expected, None, size, updated_at,
                    "Ramziy havola yoki maxsus yönaltirilgan manzil aniqlandi",
                    is_security_error=True,
                ))
                continue
            if not target.is_file():
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_UNREADABLE, "changed",
                    expected, None, size, updated_at,
                    "Körsatilgan manzil oddiy fayl emas",
                ))
                continue
            actual = _stable_sha256(target, chunk_size=chunk_size)
            if expected is None:
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_NEW, "new",
                    None, actual, target.stat().st_size, "Yangi fayl",
                    "Etalonda mavjud bo‘lmagan yangi fayl aniqlandi",
                ))
            elif actual == expected:
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_INTACT, "ok",
                    expected, actual, size, updated_at, "O‘zgarish aniqlanmadi",
                ))
            else:
                findings.append(IntegrityFinding(
                    path_str, name, STATUS_MODIFIED, "changed",
                    expected, actual, size, updated_at, "SHA-256 xesh etalon bilan mos emas",
                ))
        except OSError as exc:
            findings.append(IntegrityFinding(
                path_str, name, STATUS_UNREADABLE, "changed",
                expected, None, size, updated_at, str(exc),
                is_security_error=_is_security_error_message(str(exc)),
            ))
    return findings


def record_comparison_events(
    database,
    findings: list[IntegrityFinding],
    *,
    details_prefix: str = "Disk bilan solishtirish",
) -> int:
    """Aniqlangan farq va xatolarni HMAC bilan himoyalangan hodisalar jurnaliga yozadi."""
    recorded = 0
    for item in findings:
        if item.status == STATUS_INTACT:
            continue
        if item.status == STATUS_MODIFIED:
            database.add_event(
                "MODIFIED",
                item.path,
                old_sha256=item.expected_sha256,
                new_sha256=item.actual_sha256,
                details=f"{details_prefix}: {item.details}",
            )
            recorded += 1
        elif item.status == STATUS_DELETED:
            database.add_event(
                "DELETED",
                item.path,
                old_sha256=item.expected_sha256,
                new_sha256=None,
                details=f"{details_prefix}: {item.details}",
            )
            recorded += 1
        elif item.status == STATUS_NEW:
            database.add_event(
                "CREATED",
                item.path,
                old_sha256=None,
                new_sha256=item.actual_sha256,
                details=f"{details_prefix}: {item.details}",
            )
            recorded += 1
        elif item.status == STATUS_UNREADABLE:
            event_type = "SECURITY_ERROR" if item.is_security_error else "ERROR"
            database.add_event(
                event_type,
                item.path,
                old_sha256=item.expected_sha256,
                new_sha256=None,
                details=f"{details_prefix}: {item.details}",
            )
            recorded += 1
    return recorded


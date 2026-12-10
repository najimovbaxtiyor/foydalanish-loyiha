"""SHA-256 böyiça nomlangan zaxira nusxalari va foydalanuvçi roziligi bilan tiklaş."""
from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from fim_app.config.settings import APP_DATA_DIR
from fim_app.core.hash_engine import has_reparse_component, _open_file_descriptor, calculate_sha256
from fim_app.security.baseline import _restrict_acl


def _valid_digest(value: str) -> str:
    digest = str(value or "").strip().lower()
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise ValueError("Zaxira uçun SHA-256 qiymati notöğri")
    return digest


def matching_baseline_paths(baseline_rows, digest: str) -> list[str]:
    """Bir xil SHA-256 qiymatiga ega barcha etalon fayl manzillarini tartibli qaytaradi."""
    expected = _valid_digest(digest)
    seen: set[str] = set()
    matches: list[str] = []
    for row in baseline_rows:
        row_digest = str(row.get("sha256") or "").strip().lower()
        path = str(row.get("path") or "")
        if row_digest == expected and path and path not in seen:
            seen.add(path)
            matches.append(path)
    return matches


def _copy_and_hash(source: Path, destination_stream, chunk_size: int = 1024 * 1024) -> str:
    """Manba faylni NOFOLLOW handle orqali nusxalaydi va descriptor identifikatorini tekşiradi."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = _open_file_descriptor(source, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or has_reparse_component(source):
            raise OSError(f"Zaxira manbasi oddiy va maxsus yönaltirilmagan fayl bölişi kerak: {source}")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                destination_stream.write(chunk)
                digest.update(chunk)
        after = os.fstat(fd)
        current = source.stat()
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_size,
            item.st_mtime_ns, item.st_ctime_ns,
        )
        if identity(before) != identity(after) or identity(after) != identity(current):
            raise OSError(f"Fayl zaxiralaş vaqtida özgardi yoki almaştirildi: {source}")
        if has_reparse_component(source):
            raise OSError(f"Zaxiralaş vaqtida manba maxsus yönaltirilgan manzil bilan almaştirildi: {source}")
        return digest.hexdigest()
    finally:
        os.close(fd)


class BackupStore:
    """Fayllarni SHA-256 nomi bilan saqlaydi; tiklaşdan oldin nusxani qayta tekşiradi."""

    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(os.path.abspath(os.fspath(
            directory if directory is not None else APP_DATA_DIR / "backups"
        )))

    def _prepare_directory(self, directory: Path) -> None:
        if has_reparse_component(self.directory):
            raise PermissionError(f"Zaxira jildi yoki ota yöli maxsus yönaltirilgan manzil: {self.directory}")
        self.directory.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(self.directory):
            raise PermissionError(f"Zaxira jildi maxsus yönaltirilgan manzil bölişi mumkin emas: {self.directory}")
        _restrict_acl(self.directory)
        if has_reparse_component(directory.parent):
            raise PermissionError(f"Zaxira jildining ota yöli maxsus yönaltirilgan manzil: {directory.parent}")
        directory.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(directory):
            raise PermissionError(f"Zaxira jildi maxsus yönaltirilgan manzil bölişi mumkin emas: {directory}")
        _restrict_acl(directory)

    def _snapshot_path(self, digest: str) -> Path:
        safe_digest = _valid_digest(digest)
        return self.directory / safe_digest[:2] / f"{safe_digest}.bin"

    def has_snapshot(self, digest: str) -> bool:
        try:
            snapshot = self._snapshot_path(digest)
            return (
                snapshot.is_file()
                and not has_reparse_component(snapshot)
                and _hash_file(snapshot) == _valid_digest(digest)
            )
        except (OSError, ValueError):
            return False

    def store_file(self, source: str | Path, expected_digest: str) -> Path:
        """Manba faylning tekşirilgan mazmunini özgarmas, atomik nusxa sifatida saqlaydi."""
        expected = _valid_digest(expected_digest)
        source_path = Path(os.path.abspath(os.fspath(source)))
        if has_reparse_component(source_path) or not source_path.is_file():
            raise OSError(f"Zaxiralanadigan manba oddiy, xavfsiz fayl bölişi kerak: {source_path}")
        target = self._snapshot_path(expected)
        self._prepare_directory(target.parent)

        if target.exists():
            if has_reparse_component(target) or _hash_file(target) != expected:
                raise OSError(f"Mavjud zaxira nusxasi buzilgan; ustidan yoziş rad etildi: {target}")
            _restrict_acl(target)
            return target

        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{expected}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as output:
                actual = _copy_and_hash(source_path, output)
                output.flush()
                os.fsync(output.fileno())
            if actual != expected or has_reparse_component(source_path):
                raise OSError(f"Manba zaxiralaş vaqtida özgardi yoki xeş mos emas: {source_path}")
            _restrict_acl(temporary)
            if has_reparse_component(target.parent):
                raise PermissionError("Zaxira jildi yoziş vaqtida maxsus yönaltirilgan manzil bilan almaştirildi")
            if target.exists():
                if has_reparse_component(target) or _hash_file(target) != expected:
                    raise OSError("Zaxira nusxasi bilan nomlangan SHA-256 mos kelmadi")
                _restrict_acl(target)
                return target
            os.replace(temporary, target)
            _restrict_acl(target)
            return target
        finally:
            temporary.unlink(missing_ok=True)

    def restore_file(
        self,
        destination: str | Path,
        expected_digest: str,
        monitored_root: str | Path | None = None,
        *,
        allowed_targets=None,
    ) -> Path:
        """Faqat etalon qamrovi içiga, tasdiqlangan SHA-256 nusxasini atomik tiklaydi."""
        if monitored_root is None and allowed_targets is None:
            raise ValueError("Tiklaş uçun kuzatiladigan jild yoki ruxsat etilgan fayllar röyxati körsatilişi kerak")
        if monitored_root is not None and allowed_targets is not None:
            raise ValueError("Tiklaş qamrovi bir vaqtda ham jild, ham fayllar röyxati bölişi mumkin emas")
        expected = _valid_digest(expected_digest)
        target = Path(os.path.abspath(os.path.expanduser(os.fspath(destination))))
        if monitored_root is not None:
            root = Path(os.path.abspath(os.fspath(monitored_root)))
            if has_reparse_component(root) or not root.is_dir():
                raise PermissionError("Kuzatiladigan asosiy jild xavfsiz yoki mavjud emas")
            try:
                common = os.path.normcase(os.path.commonpath((str(root), str(target))))
            except ValueError as exc:
                raise ValueError("Tiklaş manzili kuzatiladigan jilddan taşqarida") from exc
            if common != os.path.normcase(str(root)) or os.path.normcase(str(target)) == os.path.normcase(str(root)):
                raise ValueError("Tiklaş manzili kuzatiladigan jild içida bölişi kerak")
        else:
            allowed_norms = {
                os.path.normcase(os.path.abspath(os.path.expanduser(os.fspath(item))))
                for item in allowed_targets
            }
            if has_reparse_component(target.parent) or has_reparse_component(target):
                raise PermissionError("Tiklaş manzili ramziy havola, ulaniş jildi yoki maxsus yönaltirilgan manzil orqali ötadi")
            target_norm = os.path.normcase(str(target))
            resolved_norm = os.path.normcase(str(target.resolve(strict=False)))
            if target_norm not in allowed_norms and resolved_norm not in allowed_norms:
                raise ValueError("Tiklaş manzili tanlangan etalon fayllari röyxatidan taşqarida")
        if has_reparse_component(target.parent) or has_reparse_component(target):
            raise PermissionError("Tiklaş manzili ramziy havola, ulaniş jildi yoki maxsus yönaltirilgan manzil orqali ötadi")
        target.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(target.parent):
            raise PermissionError("Tiklaş jildi yaratiş vaqtida maxsus yönaltirilgan manzil bilan almaştirildi")

        snapshot = self._snapshot_path(expected)
        if has_reparse_component(snapshot) or not snapshot.is_file():
            raise FileNotFoundError(f"SHA-256 uçun zaxira nusxasi topilmadi: {expected}")
        if _hash_file(snapshot) != expected:
            raise OSError("Zaxira nusxasi SHA-256 tekşiruvidan ötmadi; tiklaş rad etildi")

        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.fim-restore-", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as output:
                restored_digest = _copy_and_hash(snapshot, output)
                output.flush()
                os.fsync(output.fileno())
            if restored_digest != expected:
                raise OSError("Tiklaş vaqtida zaxira nusxasi özgardi")
            if has_reparse_component(target.parent) or has_reparse_component(target):
                raise PermissionError("Tiklaşdan oldin manzil maxsus yönaltirilgan manzil bilan almaştirildi")
            os.replace(temporary, target)
            if has_reparse_component(target) or calculate_sha256(target) != expected:
                raise OSError("Tiklangandan söng fayl xeşi yoki yöl xavfsizligi tekşiruvdan ötmadi")
            return target
        finally:
            temporary.unlink(missing_ok=True)


def _hash_file(path: Path) -> str:
    """Zaxira faylini xeş hisoblaş modulining havolani kuzatmasdan oçiş va fayl aynanligini tekşiriş bilan tekşiradi."""
    return calculate_sha256(path)

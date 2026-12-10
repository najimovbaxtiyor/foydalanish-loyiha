"""Takroriy hodisalarni çeklovçi va xavfga mos ogohlantiriş mexanizmi."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import os
import threading
import time
from typing import Mapping, Any

from fim_app.core.risk import classify_event_risk


@dataclass(frozen=True)
class SecurityAlert:
    title: str
    message: str
    severity: str
    event_type: str
    path: str


class AlertManager:
    """Bir xil xavfsizlik hodisasiga vaqtinçalik çeklov qöyadi va xotirani çegaralaydi."""

    def __init__(self, cooldown_seconds: float = 30.0, max_entries: int = 4096) -> None:
        if cooldown_seconds < 0:
            raise ValueError("Takroriy ogohlantiriş oraliği manfiy bölişi mumkin emas")
        if max_entries < 32:
            raise ValueError("Saqlanadigan hodisalar soni kamida 32 bölişi kerak")
        self.cooldown_seconds = float(cooldown_seconds)
        self.max_entries = int(max_entries)
        self._recent: OrderedDict[tuple[str, str, str], float] = OrderedDict()
        self._lock = threading.Lock()

    def evaluate(self, event: Mapping[str, Any]) -> SecurityAlert | None:
        event_type = str(event.get("event_type") or "UNKNOWN").strip().upper()
        severity = classify_event_risk(event_type)
        if severity not in {"KRITIK", "YUQORI"}:
            return None

        raw_path = str(event.get("path") or "").strip()
        display_path = os.path.abspath(raw_path) if raw_path else ""
        dedup_path = os.path.normcase(display_path) if display_path else ""
        old_digest = str(event.get("old_sha256") or "").strip().lower()
        new_digest = str(event.get("new_sha256") or "").strip().lower()
        fingerprint = f"{old_digest}:{new_digest}" if old_digest or new_digest else str(
            event.get("details") or ""
        )[:256]
        key = (event_type, dedup_path, fingerprint)
        now = time.monotonic()

        with self._lock:
            previous = self._recent.get(key)
            if previous is not None and now - previous < self.cooldown_seconds:
                self._recent.move_to_end(key)
                return None
            self._recent[key] = now
            self._recent.move_to_end(key)
            # Katta miqdordagi noyob hodisalar ham xotirani cheksiz oshirmaydi.
            while len(self._recent) > self.max_entries:
                self._recent.popitem(last=False)
            # Eski yozuvlarni ham navbat boshidan tozalaymiz.
            cutoff = now - max(self.cooldown_seconds * 2, 60.0)
            while self._recent:
                _old_key, seen = next(iter(self._recent.items()))
                if seen >= cutoff:
                    break
                self._recent.popitem(last=False)

        titles = {
            "SECURITY_ERROR": "Xavfsizlik nazorati xavfli holatni aniqladi",
            "BASELINE_TAMPERED": "Etalon ma'lumotlari özgartirilgan bölişi mumkin",
            "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
            "MODIFIED": "Kuzatilayotgan fayl özgartirildi",
            "DELETED": "Kuzatilayotgan fayl öçirildi",
            "MOVED": "Kuzatilayotgan fayl joyi özgartirildi",
            "DIRECTORY_DELETED": "Içki jild öçirildi",
            "DIRECTORY_MOVED": "Jild joyi özgartirildi",
        }
        title = titles.get(event_type, "Muhim xavfsizlik hodisasi")
        details = str(event.get("details") or "").strip()
        message = f"Fayl yoki jild: {display_path or 'Manzil körsatilmagan'}"
        if details:
            message += f"\n\nIzoh: {details[:700]}"
        return SecurityAlert(
            title=title,
            message=message,
            severity=severity,
            event_type=event_type,
            path=display_path,
        )

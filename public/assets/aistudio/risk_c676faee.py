"""FIM hodisalari uchun tushunarli xavf darajasini aniqlash."""
from __future__ import annotations

CRITICAL_EVENTS = {"SECURITY_ERROR", "BASELINE_TAMPERED", "JOURNAL_INTEGRITY_ERROR", "DATABASE_TAMPERED", "EVENT_GUARD_ERROR"}
HIGH_EVENTS = {"MODIFIED", "DELETED", "MOVED", "DIRECTORY_DELETED", "DIRECTORY_MOVED"}
MEDIUM_EVENTS = {"ERROR", "RETRY", "MOVED_PENDING"}


def classify_event_risk(event_type: str) -> str:
    """Hodisa turini foydalanuvchiga ko'rsatiladigan xavf darajasiga o'tkazadi."""
    normalized = str(event_type or "").strip().upper()
    if normalized in CRITICAL_EVENTS:
        return "KRITIK"
    if normalized in HIGH_EVENTS:
        return "YUQORI"
    if normalized in MEDIUM_EVENTS:
        return "O'RTA"
    if normalized in {"CREATED", "RESTORED", "BASELINE_CREATED", "MONITOR_STARTED", "MONITOR_STOPPED", "BACKGROUND_START_REQUESTED", "BACKGROUND_STARTED", "BACKGROUND_STOP_REQUESTED", "BACKGROUND_STOPPED", "BACKUP_EXPORTED", "BACKUP_VERIFIED", "AUTOSTART_ENABLED", "AUTOSTART_DISABLED"}:
        return "PAST"
    return "NOMA'LUM"

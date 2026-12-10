from fim_app.core.risk import classify_event_risk


def test_event_risk_classification() -> None:
    assert classify_event_risk("SECURITY_ERROR") == "KRITIK"
    assert classify_event_risk("DELETED") == "YUQORI"
    assert classify_event_risk("RETRY") == "O'RTA"
    assert classify_event_risk("CREATED") == "PAST"
    assert classify_event_risk("UNEXPECTED_EVENT") == "NOMA'LUM"



def test_management_actions_are_low_risk() -> None:
    for event_type in (
        "BASELINE_CREATED", "MONITOR_STARTED", "MONITOR_STOPPED",
        "BACKGROUND_START_REQUESTED", "BACKGROUND_STARTED", "BACKGROUND_STOP_REQUESTED", "BACKGROUND_STOPPED", "BACKUP_EXPORTED", "BACKUP_VERIFIED",
        "AUTOSTART_ENABLED", "AUTOSTART_DISABLED",
    ):
        assert classify_event_risk(event_type) == "PAST"

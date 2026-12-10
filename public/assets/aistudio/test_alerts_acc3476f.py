from fim_app.core.alerts import AlertManager


def test_alert_manager_only_notifies_for_high_and_critical_events() -> None:
    manager = AlertManager()
    assert manager.evaluate({"event_type": "CREATED", "path": "new.txt"}) is None
    assert manager.evaluate({"event_type": "MODIFIED", "path": "important.txt"}) is not None
    assert manager.evaluate({"event_type": "SECURITY_ERROR", "path": "important.txt"}) is not None


def test_alert_manager_suppresses_only_identical_events_during_cooldown(monkeypatch) -> None:
    import fim_app.core.alerts as alerts_module

    now = {"value": 100.0}
    monkeypatch.setattr(alerts_module.time, "monotonic", lambda: now["value"])
    manager = AlertManager(cooldown_seconds=30)
    first = {
        "event_type": "MODIFIED",
        "path": "important.txt",
        "old_sha256": "a" * 64,
        "new_sha256": "b" * 64,
    }
    assert manager.evaluate(first) is not None
    assert manager.evaluate(first) is None
    changed = {**first, "new_sha256": "c" * 64}
    assert manager.evaluate(changed) is not None
    now["value"] += 31
    assert manager.evaluate(first) is not None


def test_alert_manager_keeps_deduplication_memory_bounded() -> None:
    manager = AlertManager(max_entries=32)
    for index in range(100):
        alert = manager.evaluate({
            "event_type": "MODIFIED",
            "path": f"file-{index}.txt",
            "new_sha256": f"{index:064x}",
        })
        assert alert is not None
    assert len(manager._recent) <= 32

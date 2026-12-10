import csv
from pathlib import Path

from fim_app.reports.exporter import ReportExporter
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_csv_export_neutralizes_formula_injection(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", '=HYPERLINK("https://example.invalid")')
    destination = tmp_path / "report.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Fayl manzili"].startswith("'=")


def test_csv_export_includes_risk_level(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("SECURITY_ERROR", "C:/protected/file.dll")
    destination = tmp_path / "risk-report.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Xavf darajasi"] == "JIDDIY"


def test_iter_events_streams_all_verified_rows_in_descending_order(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    for index in range(7):
        database.add_event("CREATED", f"file-{index}.txt")
    rows = list(database.iter_events(batch_size=2))
    assert [row["path"] for row in rows] == [
        f"file-{index}.txt" for index in reversed(range(7))
    ]
    assert all(row["integrity_status"] == "HMAC bilan tasdiqlangan" for row in rows)


def test_iter_events_rejects_tampered_journal_before_yielding(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "original.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")
    with pytest.raises(PermissionError):
        list(database.iter_events(batch_size=1))


def test_csv_export_uses_new_uzbek_alphabet_for_medium_risk(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("RETRY", "C:/files/sample.txt")
    destination = tmp_path / "medium-risk.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Xavf darajasi"] == "ÖRTA"


def test_csv_export_does_not_expose_untranslated_event_codes(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("UNRECOGNIZED_INTERNAL_EVENT", "C:/files/sample.txt")
    destination = tmp_path / "unknown-event.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Hodisa turi"] == "BOŞQA HODISA"


def test_csv_export_rejects_symlink_destination_and_parent(tmp_path: Path) -> None:
    import pytest

    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", str(tmp_path / "doc.txt"))

    real_file = tmp_path / "real.csv"
    real_file.write_text("do-not-overwrite", encoding="utf-8")
    link_file = tmp_path / "link.csv"

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"

    try:
        link_file.symlink_to(real_file)
        link_dir.symlink_to(real_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink yaratish ushbu muhitda qo‘llab-quvvatlanmaydi")

    exporter = ReportExporter(database)
    with pytest.raises(PermissionError):
        exporter.export_csv(link_file)
    assert real_file.read_text(encoding="utf-8") == "do-not-overwrite"

    with pytest.raises(PermissionError):
        exporter.export_csv(link_dir / "nested.csv")
    assert not (real_dir / "nested.csv").exists()


import hashlib
import json
import os
import zipfile

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


@pytest.mark.skipif(os.name != "nt", reason="Secure backup bundle requires Windows DPAPI")
def test_secure_backup_contains_signed_database_key_and_event_guard(tmp_path) -> None:
    app_data = tmp_path / "app-data"
    database_path = app_data / "fim.db"
    key_path = app_data / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()

    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", str(watched / "sample.txt"))

    destination = tmp_path / "external" / "FIM-backup.fimbackup"
    result = database.export_secure_backup(destination)
    assert result == destination
    assert destination.is_file()
    verified = database.verify_secure_backup_bundle(destination)
    assert verified["format"] == "FIM-SECURE-BACKUP"
    assert verified["original_database_path"] == str(database_path)

    with zipfile.ZipFile(destination, "r") as archive:
        names = set(archive.namelist())
        assert "database/fim.db" in names
        assert "security/security.key.dpapi" in names
        assert "integrity/fim.db.event.guard" in names
        manifest = json.loads(archive.read("manifest.json").decode("utf-8"))

        payload = manifest["payload"]
        assert payload["original_database_path"] == str(database_path)
        assert payload["original_key_path"] == str(key_path)
        assert payload["key_protection"].startswith("Windows DPAPI")
        assert database.integrity.verify_payload(payload, manifest["signature"])

        for name, expected_digest in payload["files"].items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == expected_digest

    # Tekshiruv arxivdagi DPAPI kalitiga tayanadi, joriy kalit fayliga emas.
    key_path.unlink()
    assert database.verify_secure_backup_bundle(destination)["format"] == "FIM-SECURE-BACKUP"



@pytest.mark.skipif(os.name != "nt", reason="Secure backup bundle requires Windows DPAPI")
def test_secure_backup_verifier_rejects_changed_archive_payload(tmp_path) -> None:
    database_path = tmp_path / "app-data" / "fim.db"
    key_path = tmp_path / "app-data" / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    destination = tmp_path / "valid.fimbackup"
    database.export_secure_backup(destination)

    tampered = tmp_path / "tampered.fimbackup"
    with zipfile.ZipFile(destination, "r") as source, zipfile.ZipFile(tampered, "w") as target:
        for name in source.namelist():
            data = source.read(name)
            if name == "database/fim.db":
                data += b"tampered"
            target.writestr(name, data)

    with pytest.raises(PermissionError):
        database.verify_secure_backup_bundle(tampered)

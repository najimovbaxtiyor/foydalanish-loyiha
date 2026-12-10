"""FIM (Integrex) dasturining Windows foydalanuvçi profiliga mos sozlamalari."""
from __future__ import annotations
import os
from pathlib import Path

APP_NAME = "Integrex (FIM) — Fayl yaxlitligini nazorat qiliş"
APP_VERSION = "0.3.0"
DEFAULT_HASH_ALGORITHM = "sha256"
DEFAULT_SCAN_CHUNK_SIZE = 1024 * 1024


def _data_home() -> Path:
    root = os.environ.get("LOCALAPPDATA")
    if root:
        return Path(root) / "Integrex"
    return Path.home() / ".integrex"


def legacy_data_home() -> Path:
    """Oldingi %LOCALAPPDATA%\\FIM ma'lumotlar katalogi (migratsiya uçun)."""
    root = os.environ.get("LOCALAPPDATA")
    if root:
        return Path(root) / "FIM"
    return Path.home() / ".fim"


APP_DATA_DIR = _data_home()
DATABASE_PATH = APP_DATA_DIR / "fim.db"
LOG_PATH = APP_DATA_DIR / "logs" / "fim.log"

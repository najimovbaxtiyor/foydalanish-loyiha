"""FIM ilovasini grafik oynada yoki fon kuzatuvi tartibida işga tuşiriş."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Integrex (FIM) — Fayl yaxlitligini nazorat qiliş")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--fon-kuzatuvi", metavar="JILD_MANZILI", help="Grafik oynasiz fon kuzatuvini boşlaş")
    modes.add_argument(
        "--zaxirani-tekşir",
        "--zaxirani-tekshir",
        dest="zaxirani_tekshir",
        metavar="ARXIV_MANZILI",
        help="DPAPI bilan himoyalangan zaxira arxivini tekşirish",
    )
    modes.add_argument("--build-smoke-test", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.build_smoke_test:
        # Validate imports in a frozen executable without opening a GUI or
        # changing the user\u0027s database, key, monitored files or backup store.
        import importlib
        for module in ("fim_app.main", "fim_app.ui.app", "fim_app.background",
                       "fim_app.security.scheduler", "fim_app.reports.exporter"):
            importlib.import_module(module)
        return
    if args.zaxirani_tekshir:
        from fim_app.config.settings import DATABASE_PATH
        from fim_app.storage.database import Database
        try:
            payload = Database(DATABASE_PATH).verify_secure_backup_bundle(args.zaxirani_tekshir)
        except Exception as exc:
            print(f"Zaxira arxivi tekşiruvdan ötmadi: {exc}", file=sys.stderr)
            raise SystemExit(2)
        created_at = str(payload.get("created_at") or "Noma'lum")
        original_path = str(payload.get("original_database_path") or "Manzil körsatilmagan")
        print("Zaxira arxivi ishonçli; barcha xeshlar va imzolar tasdiqlandi.")
        print(f"Yaratilgan vaqt: {created_at}")
        print(f"Asl ma'lumotlar bazasi: {original_path}")
        return
    if args.fon_kuzatuvi:
        from fim_app.background import run_background_worker
        raise SystemExit(run_background_worker(args.fon_kuzatuvi))
    from fim_app.main import main as run_gui
    run_gui()


if __name__ == "__main__":
    main()

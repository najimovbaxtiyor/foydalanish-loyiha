"""FIM ilovasining ishga tushirish nuqtasi."""
from fim_app.config.settings import DATABASE_PATH
from fim_app.storage.database import Database
from fim_app.ui.app import FIMDashboard


def main() -> None:
    database = Database(DATABASE_PATH)
    database.initialize()
    FIMDashboard(database).run()

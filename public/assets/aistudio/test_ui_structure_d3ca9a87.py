"""Integrex (FIM) 9 ta ekran tuzilmasi va UI modul bog‘lanishlari testlari."""
from __future__ import annotations

import ast
import re
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

EXPECTED_SCREENS = [
    ("dashboard", "Boshqaruv paneli"),
    ("monitor", "Real vaqt monitoringi"),
    ("files", "Fayllar va papkalar"),
    ("events", "Hodisalar jurnali"),
    ("security", "Xavfsizlik markazi"),
    ("backup", "Zaxira nusxalari"),
    ("reports", "Hisobotlar"),
    ("settings", "Sozlamalar"),
    ("about", "Dastur haqida"),
]


class UIStructureTests(unittest.TestCase):
    def test_ui_modules_compile_cleanly_and_expose_expected_symbols(self) -> None:
        ui_dir = SRC_DIR / "fim_app" / "ui"
        files = [
            ui_dir / "theme.py",
            ui_dir / "pages" / "__init__.py",
            ui_dir / "pages" / "dashboard_monitor.py",
            ui_dir / "pages" / "files_events.py",
            ui_dir / "pages" / "security_backup.py",
            ui_dir / "pages" / "reports_settings_about.py",
            ui_dir / "app.py",
        ]
        defined_functions: set[str] = set()
        defined_classes: set[str] = set()
        app_methods: set[str] = set()

        for file_path in files:
            source = file_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(file_path))
            for node in tree.body:
                if isinstance(node, ast.FunctionDef):
                    defined_functions.add(node.name)
                elif isinstance(node, ast.ClassDef):
                    defined_classes.add(node.name)
                    if node.name == "FIMDashboard":
                        app_methods = {
                            item.name for item in node.body if isinstance(item, ast.FunctionDef)
                        }

        for expected_builder in (
            "build_dashboard_page",
            "build_monitor_page",
            "build_files_page",
            "build_events_page",
            "build_security_page",
            "build_backup_page",
            "build_reports_page",
            "build_settings_page",
            "build_about_page",
        ):
            self.assertIn(expected_builder, defined_functions)

        self.assertIn("FIMDashboard", defined_classes)
        for required_method in (
            "show_screen",
            "_choose_folder",
            "_choose_single_file",
            "_choose_multiple_files",
            "_resolve_ui_target_selection",
            "_restore_baseline_selection_state",
            "_scan_baseline",
            "_start_monitor",
            "_stop_monitor",
            "_refresh_monitor_page",
            "_refresh_monitor_feed",
            "_compare_files_with_disk",
            "_verify_selected_baseline_file",
            "_restore_selected_baseline_file",
            "_refresh_events",
            "_restore_selected_event",
            "_run_security_diagnostics",
            "_audit_selected_folder_security",
            "_verify_all_backup_snapshots",
            "_prompt_backup_target_path",
            "_restore_selected_backup_snapshot",
            "_export_secure_backup",
            "_verify_secure_backup",
            "_refresh_reports_page",
            "_export",
            "_save_preferences_action",
            "_reset_preferences_action",
            "_show_help",
        ):
            self.assertIn(required_method, app_methods)

        dash_text = (ui_dir / "pages" / "dashboard_monitor.py").read_text(encoding="utf-8")
        files_events_text = (ui_dir / "pages" / "files_events.py").read_text(encoding="utf-8")
        self.assertIn("Bitta fayl…", dash_text)
        self.assertIn("Bir nechta fayl…", dash_text)
        self.assertIn("Bitta fayl…", files_events_text)
        self.assertIn("Bir nechta fayl…", files_events_text)
        self.assertIn("FAYL NOMI", files_events_text)
        self.assertIn("TO‘LIQ MANZIL", files_events_text)

    def test_nav_items_define_all_nine_screens_in_order(self) -> None:
        pages_init = (SRC_DIR / "fim_app" / "ui" / "pages" / "__init__.py").read_text(encoding="utf-8")
        tree = ast.parse(pages_init)
        nav_value = None
        for node in tree.body:
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "NAV_ITEMS":
                nav_value = ast.literal_eval(node.value)
                break
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "NAV_ITEMS":
                        nav_value = ast.literal_eval(node.value)
                        break
        self.assertIsNotNone(nav_value)
        pairs = [(item[0], item[3]) for item in nav_value]
        self.assertEqual(pairs, EXPECTED_SCREENS)

    def test_all_page_app_references_and_button_commands_resolve_on_dashboard(self) -> None:
        ui_dir = SRC_DIR / "fim_app" / "ui"
        app_tree = ast.parse((ui_dir / "app.py").read_text(encoding="utf-8"))
        fim_cls = next(
            node for node in app_tree.body if isinstance(node, ast.ClassDef) and node.name == "FIMDashboard"
        )
        app_methods = {node.name for node in fim_cls.body if isinstance(node, ast.FunctionDef)}
        app_attrs = set(app_methods)
        for node in ast.walk(fim_cls):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                        app_attrs.add(target.attr)
            elif isinstance(node, ast.AnnAssign):
                target = node.target
                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                    app_attrs.add(target.attr)

        assigned_in_pages: set[str] = set()
        loaded_in_pages: list[tuple[str, int, str]] = []
        page_commands: list[tuple[str, int, str]] = []
        pages = sorted((ui_dir / "pages").glob("*.py"))

        for page_path in pages:
            tree = ast.parse(page_path.read_text(encoding="utf-8"), filename=str(page_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "app":
                    if isinstance(node.ctx, ast.Store):
                        assigned_in_pages.add(node.attr)
                    elif isinstance(node.ctx, ast.Load):
                        loaded_in_pages.append((page_path.name, node.lineno, node.attr))
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "command":
                            val = kw.value
                            if isinstance(val, ast.Attribute) and isinstance(val.value, ast.Name) and val.value.id == "app":
                                page_commands.append((page_path.name, node.lineno, val.attr))
                            elif isinstance(val, ast.Lambda) and isinstance(val.body, ast.Call):
                                func = val.body.func
                                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "app":
                                    page_commands.append((page_path.name, node.lineno, func.attr))

        missing_loads = [
            item for item in loaded_in_pages
            if item[2] not in app_attrs and item[2] not in assigned_in_pages
        ]
        self.assertEqual(missing_loads, [], f"Sahifalarda topilmagan app atributlari: {missing_loads}")
        missing_commands = [item for item in page_commands if item[2] not in app_methods]
        self.assertEqual(missing_commands, [], f"Sahifalarda topilmagan tugma komandalar: {missing_commands}")

    def test_ui_files_have_no_turkish_diacritics_in_strings(self) -> None:
        ui_files = [
            *sorted((SRC_DIR / "fim_app" / "ui" / "pages").glob("*.py")),
            SRC_DIR / "fim_app" / "ui" / "app.py",
            SRC_DIR / "fim_app" / "ui" / "theme.py",
            SRC_DIR / "fim_app" / "main.py",
            SRC_DIR / "fim_app" / "config" / "preferences.py",
        ]
        for file_path in ui_files:
            text = file_path.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"[şçöŞÇÖ]", text),
                f"Kutilmagan imlo belgisi topildi: {file_path}",
            )

    def test_windows_compatibility_and_responsive_ui_safeguards_present(self) -> None:
        app_text = (SRC_DIR / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
        theme_text = (SRC_DIR / "fim_app" / "ui" / "theme.py").read_text(encoding="utf-8")
        bg_text = (SRC_DIR / "fim_app" / "background.py").read_text(encoding="utf-8")
        self.assertIn("enable_windows_dpi_awareness", app_text)
        self.assertIn("winfo_screenwidth", app_text)
        self.assertIn("_safe_after", app_text)
        self.assertIn("_pending_after_ids", app_text)
        self.assertIn("register_scrollable_canvas", app_text)
        self.assertIn("create_scrollable_page", theme_text)
        self.assertIn("install_scroll_router", theme_text)
        self.assertIn("_integrex_scroll_router_installed", theme_text)
        self.assertIn("<Button-4>", theme_text)
        self.assertIn("<Button-5>", theme_text)
        self.assertNotIn("unbind_all", theme_text)
        self.assertIn("GetExitCodeProcess", bg_text)
        self.assertNotIn('getattr(subprocess, "DETACHED_PROCESS"', bg_text)
        for rel in (
            "security/baseline.py",
            "storage/database.py",
            "security/scheduler.py",
        ):
            self.assertIn("CREATE_NO_WINDOW", (SRC_DIR / "fim_app" / rel).read_text(encoding="utf-8"))

    def test_scroll_router_and_dpi_awareness_logic(self) -> None:
        import types

        try:
            import tkinter as tk
            from tkinter import ttk
            from fim_app.ui import theme
        except ImportError:
            # Tkinter yo'q muhitlarda ham theme.py ichidagi sof mantiqiy marshrutizator va
            # non-Windows DPI himoyasini mustaqil sinaymiz (real GUI o'rnini bosmaydi).
            class _FakeBase:
                pass

            class _FakeTreeview(_FakeBase):
                pass

            class _FakeText(_FakeBase):
                pass

            class _FakeListbox(_FakeBase):
                pass

            class _FakeCombobox(_FakeBase):
                pass

            fake_tk = types.ModuleType("tkinter")
            fake_tk.Tk = object
            fake_tk.Misc = object
            fake_tk.Frame = object
            fake_tk.Widget = object
            fake_tk.Label = object
            fake_tk.Canvas = object
            fake_tk.Text = _FakeText
            fake_tk.Listbox = _FakeListbox
            fake_tk.TclError = RuntimeError
            fake_ttk = types.ModuleType("tkinter.ttk")
            fake_ttk.Treeview = _FakeTreeview
            fake_ttk.Combobox = _FakeCombobox
            fake_tk.ttk = fake_ttk

            prev_tk = sys.modules.get("tkinter")
            prev_ttk = sys.modules.get("tkinter.ttk")
            sys.modules["tkinter"] = fake_tk
            sys.modules["tkinter.ttk"] = fake_ttk
            try:
                import importlib
                theme = importlib.import_module("fim_app.ui.theme")
            finally:
                if prev_tk is None:
                    sys.modules.pop("tkinter", None)
                else:
                    sys.modules["tkinter"] = prev_tk
                if prev_ttk is None:
                    sys.modules.pop("tkinter.ttk", None)
                else:
                    sys.modules["tkinter.ttk"] = prev_ttk
            tk = fake_tk
            ttk = fake_ttk

        # 1. Windows bo'lmagan muhitda DPI funksiyasi xatosiz qaytishi
        orig_name = theme.os.name
        try:
            theme.os.name = "posix"
            self.assertIsNone(theme.enable_windows_dpi_awareness())
        finally:
            theme.os.name = orig_name

        # 2. install_scroll_router takroran bog'lanish yaratmasligi
        class FakeRoot:
            def __init__(self) -> None:
                self.bindings = []
            def winfo_toplevel(self):
                return self
            def bind_all(self, seq, func, add=None):
                self.bindings.append((seq, func, add))

        fake_root = FakeRoot()
        for _ in range(10):
            theme.install_scroll_router(fake_root)
        self.assertEqual(len(fake_root.bindings), 3)
        self.assertEqual([b[0] for b in fake_root.bindings], ["<MouseWheel>", "<Button-4>", "<Button-5>"])

        # 3. Ichki vidjetdan Canvas topilishi, Treeview/Text/Combobox esa saqlanishi
        class FakeCanvas:
            def __init__(self, mapped: bool, c_h: int, req_h: int) -> None:
                self._mapped = mapped
                self._c_h = c_h
                self.scrolls = []
                self._integrex_scroll_canvas = self
                self._integrex_scroll_inner = types.SimpleNamespace(winfo_reqheight=lambda: req_h)
            def winfo_exists(self):
                return True
            def winfo_ismapped(self):
                return self._mapped
            def winfo_height(self):
                return self._c_h
            def yview_scroll(self, n, what):
                self.scrolls.append((n, what))

        canvas = FakeCanvas(mapped=True, c_h=600, req_h=900)
        inner = types.SimpleNamespace(master=canvas, _integrex_scroll_canvas=canvas)
        panel = types.SimpleNamespace(master=inner)
        child_btn = types.SimpleNamespace(master=panel)
        self.assertIs(theme._find_scroll_target(child_btn), canvas)

        tree_cls = ttk.Treeview
        text_cls = tk.Text
        combo_cls = ttk.Combobox
        tree_widget = tree_cls.__new__(tree_cls)
        tree_widget.master = panel
        text_widget = text_cls.__new__(text_cls)
        text_widget.master = panel
        combo_widget = combo_cls.__new__(combo_cls)
        combo_widget.master = panel
        self.assertIsNone(theme._find_scroll_target(tree_widget))
        self.assertIsNone(theme._find_scroll_target(text_widget))
        self.assertIsNone(theme._find_scroll_target(combo_widget))

        # 4. Windows (MouseWheel) va Linux (Button-4 / Button-5) hodisalari
        self.assertTrue(theme._scroll_canvas_for_event(canvas, types.SimpleNamespace(delta=-120, num=None)))
        self.assertTrue(theme._scroll_canvas_for_event(canvas, types.SimpleNamespace(delta=120, num=None)))
        self.assertTrue(theme._scroll_canvas_for_event(canvas, types.SimpleNamespace(delta=0, num=4)))
        self.assertTrue(theme._scroll_canvas_for_event(canvas, types.SimpleNamespace(delta=0, num=5)))
        self.assertEqual(canvas.scrolls, [(2, "units"), (-2, "units"), (-2, "units"), (2, "units")])

        # Ko'rinmayotgan (yashirin) sahifa skroll qilinmaydi
        hidden_canvas = FakeCanvas(mapped=False, c_h=600, req_h=900)
        self.assertFalse(theme._scroll_canvas_for_event(hidden_canvas, types.SimpleNamespace(delta=-120, num=None)))

    def test_dashboard_smoke_navigation_across_all_nine_screens(self) -> None:
        try:
            import tkinter as tk
            from fim_app.storage.database import Database
            from fim_app.security.baseline import BaselineIntegrity
            from fim_app.ui.app import FIMDashboard
        except ImportError as exc:
            pytest.skip(f"Tkinter yoki watchdog ushbu muhitda mavjud emas: {exc}")

        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp)
            db = Database(
                root_dir / "fim.db",
                integrity=BaselineIntegrity(key_path=root_dir / "hmac.key"),
            )
            db.initialize()
            try:
                app = FIMDashboard(db)
            except tk.TclError as exc:
                pytest.skip(f"Grafik displey mavjud emas: {exc}")

            try:
                self.assertEqual(len(app.screens), 9)
                for _cycle in range(2):
                    for key, _title in EXPECTED_SCREENS:
                        app.show_screen(key)
                        app.root.update_idletasks()
                        self.assertEqual(app._current_screen, key)
                app.show_screen("dashboard")
                app.root.update_idletasks()
            finally:
                app._on_close()
                self.assertTrue(app._closing)
                self.assertEqual(app._pending_after_ids, set())
                self.assertIsNone(app._safe_after(10, lambda: None))


if __name__ == "__main__":
    unittest.main()


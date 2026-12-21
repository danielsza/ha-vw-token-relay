"""BACK must not leave the VW app in the background."""
import ast
import subprocess
import types
import unittest
from pathlib import Path
from unittest import mock

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
TREE = ast.parse(SRC.read_text(encoding="utf-8"))
VW = "com.vw.carnet.releaseca"
OTHER = "com.google.android.apps.chromecast.app"


def _load(name, ns):
    fn = next(n for n in ast.walk(TREE)
              if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    return ns[name]


class Phone:
    """VW on a screen without bottom nav, another app's task underneath."""

    def __init__(self, back_exits):
        self.back_exits = back_exits
        self.front = VW
        self.commands = []

    def run(self, cmd, **_kwargs):
        line = " ".join(cmd)
        self.commands.append(line)
        if "keyevent BACK" in line and self.back_exits:
            self.front = OTHER
        elif "am start" in line:
            self.front = VW


class NavBackTests(unittest.TestCase):
    def _navigate(self, phone, screen=None):
        ns = {
            "VW_PACKAGE": VW,
            "VW_DASHBOARD_TEXTS": ("Vehicle location", "Driving data",
                                   "Vehicle information"),
            "log": mock.Mock(),
            "time": types.SimpleNamespace(sleep=lambda _s: None),
            "subprocess": types.SimpleNamespace(run=phone.run),
        }
        find = _load("_find_ui_elements", {"log": mock.Mock()})
        relay = types.SimpleNamespace(
            vw_spin="",
            _adb_check=lambda: True,
            _adb_tap=lambda *a, **k: self.fail("tapped another screen"),
            _get_foreground_activity=lambda: phone.front + "/.MainActivity",
            _dismiss_vw_alert_dialogs=lambda **k: None,
            _dismiss_vw_interstitials=lambda **k: None,
            _log_ui_summary=lambda *a, **k: None,
        )
        # The other app's "Home" tab, as seen after it is exposed
        relay._dump_ui_xml = lambda: screen or (
            '<hierarchy><node package="%s" content-desc="Home" '
            'clickable="false" bounds="[0,0][10,10]"/></hierarchy>' % OTHER)
        relay._find_ui_elements = lambda *a, **k: find(relay, *a, **k)
        return _load("_navigate_to_vehicle", ns)(relay)

    def test_back_that_exits_the_app_relaunches_it(self):
        phone = Phone(back_exits=True)
        self.assertTrue(self._navigate(phone))
        self.assertEqual(phone.front, VW)
        self.assertFalse([c for c in phone.commands if "force-stop" in c])

    def test_another_apps_home_tab_is_not_success(self):
        phone = Phone(back_exits=False)
        self._navigate(phone)
        self.assertTrue([c for c in phone.commands if "force-stop" in c])

    DASHBOARD = (
        '<hierarchy><node package="%s" text="Vehicle location" '
        'bounds="[44,16][398,76]"/><node package="%s" text="Driving data" '
        'bounds="[44,1167][320,1227]"/></hierarchy>' % (VW, VW))

    def test_vehicle_dashboard_without_tab_labels_is_left_alone(self):
        phone = Phone(back_exits=True)
        self.assertTrue(self._navigate(phone, screen=self.DASHBOARD))
        self.assertFalse([c for c in phone.commands if "keyevent" in c])
        self.assertEqual(phone.front, VW)

    def test_other_apps_dashboard_text_does_not_count(self):
        phone = Phone(back_exits=True)
        screen = self.DASHBOARD.replace(VW, OTHER)
        self._navigate(phone, screen=screen)
        self.assertTrue([c for c in phone.commands if "keyevent BACK" in c])


if __name__ == "__main__":
    unittest.main()

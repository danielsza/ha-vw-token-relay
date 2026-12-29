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
            _enter_spin_if_present=lambda _xml: False,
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


BUZZ = "702b3cc5-0000-0000-0000-000000000000"
ATLAS = "90bf07c5-0000-0000-0000-000000000000"
BUZZ_VIN, ATLAS_VIN = "WVGBUZZ0000000003", "1V2ATLAS000000002"
GARAGE = (
    '<hierarchy>'
    '<node package="{vw}" resource-id="{vw}:id/vehicleNameTextView" '
    'text="2025 ID. Buzz 1st Edition" bounds="[80,343][596,398]"/>'
    '<node package="{vw}" resource-id="{vw}:id/vehicleVinTextView" '
    'text="{buzz}" bounds="[80,398][456,441]"/>'
    '<node package="{vw}" resource-id="{vw}:id/vehicleNameTextView" '
    'text="2024 Atlas" bounds="[80,981][305,1036]"/>'
    '<node package="{vw}" resource-id="{vw}:id/vehicleVinTextView" '
    'text="{atlas}" bounds="[80,1036][440,1079]"/>'
    '</hierarchy>').format(vw=VW, buzz=BUZZ_VIN, atlas=ATLAS_VIN)
# The same list as the app draws it today (2026.10, Jetpack Compose): no
# resource ids, each car a clickable view around its name and its VIN.
# The views and their bounds are the ones the phone gave on 2026-12-27
# at 14:43:25, with the title and the "Add" button of that screen.
def _view(bounds, inside=""):
    return ('<node package="%s" class="android.view.View" resource-id="" '
            'clickable="true" bounds="%s">%s</node>' % (VW, bounds, inside))


def _text(text, bounds):
    return ('<node package="%s" class="android.widget.TextView" '
            'resource-id="" clickable="false" text="%s" bounds="%s"/>'
            % (VW, text, bounds))


GARAGE_COMPOSE = (
    '<hierarchy>'
    + _view("[50,123][170,243]")
    + _text("Garage", "[467,155][613,210]")
    + _view("[930,123][1050,243]", _text("Add", "[950,155][1030,210]"))
    + _view("[40,303][1040,901]",
            _text("2025 ID. Buzz 1st Edition", "[80,343][596,398]")
            + _text(BUZZ_VIN, "[80,398][456,441]"))
    + _view("[40,941][1040,1520]",
            _text("2024 Atlas", "[80,981][305,1036]")
            + _text(ATLAS_VIN, "[80,1036][440,1079]"))
    + '</hierarchy>')


class TheCarPickedInTheListOfCars(unittest.TestCase):
    """An app that comes up on the list of cars (after a restart, now and
    then after a reopen) is taken to the car that was asked for."""

    def _pick(self, target, vins=None, screen=GARAGE):
        ns = {
            "VW_PACKAGE": VW,
            "VW_DASHBOARD_TEXTS": ("Vehicle location",),
            "log": mock.Mock(),
            "time": types.SimpleNamespace(sleep=lambda _s: None),
            "subprocess": types.SimpleNamespace(run=lambda *a, **k: None),
        }
        find = _load("_find_ui_elements", {"log": mock.Mock()})
        compose = _load("_find_compose_vehicle_cards", {"log": mock.Mock()})
        tapped = []
        relay = types.SimpleNamespace(
            vw_spin="",
            _enter_spin_if_present=lambda _xml: False,
            _vehicle_vins={BUZZ: BUZZ_VIN, ATLAS: ATLAS_VIN} if vins is None else vins,
            _adb_check=lambda: True,
            _adb_tap=lambda x, y, label="": tapped.append(label),
            _get_foreground_activity=lambda: VW + "/com.vw.myVW.activities.ForcedGarageActivity",
            _get_valid_token=lambda *a, **k: None,
            _dismiss_vw_alert_dialogs=lambda **k: None,
            _dismiss_vw_interstitials=lambda **k: None,
            _dump_ui_xml=lambda: screen,
        )
        relay._find_ui_elements = lambda *a, **k: find(relay, *a, **k)
        relay._find_compose_vehicle_cards = lambda xml: compose(relay, xml)
        self.assertTrue(_load("_navigate_to_vehicle", ns)(relay, target_vid=target))
        self.assertEqual(len(tapped), 1)
        return tapped[0]

    SCREENS = (("with resource ids", GARAGE), ("as the app draws it today", GARAGE_COMPOSE))

    def test_the_car_that_was_asked_for(self):
        for name, screen in self.SCREENS:
            with self.subTest(name):
                self.assertIn("Buzz", self._pick(BUZZ, screen=screen))
                self.assertIn("Atlas", self._pick(ATLAS, screen=screen))

    def test_the_atlas_when_none_was_asked_for(self):
        for name, screen in self.SCREENS:
            with self.subTest(name):
                self.assertIn("Atlas", self._pick(None, screen=screen))            # as before

    def test_the_atlas_while_the_cars_vin_is_not_known_yet(self):
        for name, screen in self.SCREENS:
            with self.subTest(name):
                self.assertIn("Atlas", self._pick(BUZZ, vins={}, screen=screen))   # as before

    def test_the_list_as_the_app_draws_it_today_is_read_like_the_phone_showed_it(self):
        # 2026-12-27 14:15:26 in the relay's log: "Card '2025 ID. Buzz 1st
        # Edition' ... at (540,602)", "Card '2024 Atlas' ... at (540,1230)".
        compose = _load("_find_compose_vehicle_cards", {"log": mock.Mock()})
        cards, vins = compose(None, GARAGE_COMPOSE)
        self.assertEqual([(c[0], c[1], c[3]["text"]) for c in cards],
                         [(540, 602, "2025 ID. Buzz 1st Edition"), (540, 1230, "2024 Atlas")])
        self.assertEqual([v[3]["text"] for v in vins], [BUZZ_VIN, ATLAS_VIN])


if __name__ == "__main__":
    unittest.main()

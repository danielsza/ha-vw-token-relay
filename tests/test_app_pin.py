"""The "Enter PIN" sheet gets one S-PIN attempt, and dead tokens are dropped."""
import ast
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
TREE = ast.parse(SRC.read_text(encoding="utf-8"))
PROMPT = "type your current PIN"
FIELD = (540, 669, "[44,504][1036,834]", {})
SUBMIT = (540, 900, "[44,840][1036,960]",
          {"clickable": "true", "enabled": "true"})
HELP = (540, 441, "[44,378][1036,504]",
        {"clickable": "true", "enabled": "true"})


def _load(name, ns):
    fn = next(n for n in ast.walk(TREE)
              if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    return ns[name]


def _find(xml, text=None, class_name=None, **_kw):
    if text:
        return [FIELD] if xml.startswith("pin") else []
    return {"EditText": [FIELD], "Button": [HELP, SUBMIT]}[class_name]


class AppPinTests(unittest.TestCase):
    def _enter(self, relay, screens):
        commands = []
        relay._dump_ui_xml = mock.Mock(side_effect=screens)
        ns = {
            "VW_APP_PIN_PROMPT": PROMPT, "log": mock.Mock(),
            "time": types.SimpleNamespace(sleep=lambda _s: None),
            "subprocess": types.SimpleNamespace(
                run=lambda cmd, **_k: commands.append(cmd[-1])),
        }
        return _load("_enter_app_pin", ns)(relay, "pin"), commands

    def _relay(self, spin="1234"):
        return types.SimpleNamespace(vw_spin=spin, _find_ui_elements=_find)

    def test_sheet_that_closes_by_itself(self):
        ok, commands = self._enter(self._relay(), ["garage"])
        self.assertTrue(ok)
        self.assertEqual(commands, ["input tap 540 669", "input text 1234"])

    def test_presses_the_button_below_the_field(self):
        ok, commands = self._enter(self._relay(), ["pin", "garage"])
        self.assertTrue(ok)
        self.assertEqual(commands[-1], "input tap 540 900")

    def test_one_attempt_only_when_rejected(self):
        relay = self._relay()
        self.assertFalse(self._enter(relay, ["pin", "pin"])[0])
        self.assertEqual(self._enter(relay, []), (False, []))

    def test_failed_dump_counts_as_rejected(self):
        relay = self._relay()
        relay._find_ui_elements = lambda xml, **kw: _find(xml or "", **kw)
        self.assertFalse(self._enter(relay, [None, None])[0])
        self.assertTrue(relay._pin_failed)

    def test_no_spin_configured_types_nothing(self):
        self.assertEqual(self._enter(self._relay(spin=None), []), (False, []))


class DeadTokenTests(unittest.TestCase):
    def _drop(self, vehicle_age_min, global_age_min):
        now = datetime.now()
        relay = types.SimpleNamespace(
            _lock=mock.MagicMock(),
            global_expiry=now - timedelta(minutes=global_age_min),
            tokens={"vehicle1": {"expiry": now - timedelta(
                minutes=vehicle_age_min)}})
        _load("_drop_dead_tokens", {
            "datetime": datetime, "timedelta": timedelta,
            "DEAD_TOKEN_MIN": 60, "log": mock.Mock()})(relay)
        return list(relay.tokens)

    def test_long_dead_vehicle_token_is_dropped(self):
        self.assertEqual(self._drop(90, -20), [])

    def test_recently_expired_token_is_kept(self):
        self.assertEqual(self._drop(30, -20), ["vehicle1"])

    def test_kept_while_the_global_token_is_down_too(self):
        self.assertEqual(self._drop(90, 30), ["vehicle1"])


if __name__ == "__main__":
    unittest.main()

"""An expired token reopens the app once, and the keepalive wakes on expiry."""
import ast
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
TREE = ast.parse(SRC.read_text(encoding="utf-8"))
VW = "com.vw.carnet.releaseca"


def _load(name, ns):
    fn = next(n for n in ast.walk(TREE)
              if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    return ns[name]


def _relay(expires_in, pending_login=False, front=VW + "/.MainActivity"):
    relay = types.SimpleNamespace(
        tokens={}, lock_used=False,
        global_expiry=(None if expires_in is None
                       else datetime.now() + timedelta(seconds=expires_in)),
        _lock=mock.MagicMock(),
        _handle_pending_login=lambda: pending_login,
        _get_foreground_activity=lambda: front,
        _navigate_to_vehicle=mock.Mock(),
        _tokens_are_fresh=lambda: True,
    )
    relay._token_expiries = lambda: _load("_token_expiries", {})(relay)
    return relay


class ReopenTests(unittest.TestCase):
    def _reopen(self, relay):
        commands = []
        ns = {
            "VW_PACKAGE": VW, "log": mock.Mock(), "datetime": datetime,
            "time": types.SimpleNamespace(sleep=lambda _s: None),
            "subprocess": types.SimpleNamespace(
                run=lambda cmd, **_k: commands.append(" ".join(cmd))),
        }
        result = _load("_reopen_app_if_expired", ns)(relay)
        return result, commands

    def test_expired_token_backs_out_and_relaunches_once(self):
        relay = _relay(expires_in=-5)
        result, commands = self._reopen(relay)
        self.assertTrue(result)
        self.assertIn("keyevent BACK", commands[0])
        self.assertIn("am start", commands[1])
        result, commands = self._reopen(relay)      # same expiry again
        self.assertFalse(result)
        self.assertEqual(commands, [])

    def test_valid_or_missing_token_does_nothing(self):
        for expires_in in (300, None):
            self.assertEqual(self._reopen(_relay(expires_in)), (False, []))

    def test_login_screen_is_left_alone(self):
        relay = _relay(expires_in=-5, pending_login=True)
        self.assertEqual(self._reopen(relay), (False, []))

    def test_no_back_when_another_app_is_in_front(self):
        _result, commands = self._reopen(_relay(-5, front="other/.Main"))
        self.assertFalse([c for c in commands if "keyevent" in c])
        self.assertIn("am start", commands[0])


class WaitTests(unittest.TestCase):
    def _wait(self, expires_in):
        return _load("_next_keepalive_wait", {"datetime": datetime})(
            _relay(expires_in))

    def test_wakes_just_after_the_expiry(self):
        self.assertAlmostEqual(self._wait(60), 65, delta=1)

    def test_otherwise_keeps_the_normal_interval(self):
        for expires_in in (None, -30, 1000):
            self.assertEqual(self._wait(expires_in), 180)


if __name__ == "__main__":
    unittest.main()

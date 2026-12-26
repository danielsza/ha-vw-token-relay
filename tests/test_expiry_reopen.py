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


def _relay(expires_in, pending_login=False, front=VW + "/.MainActivity",
           cars=()):
    """A relay whose global token expires in `expires_in` seconds and that
    holds one vehicle token per entry of `cars` (seconds until its expiry)."""
    def at(seconds):
        return None if seconds is None else datetime.now() + timedelta(seconds=seconds)

    relay = types.SimpleNamespace(
        tokens={"car%d" % i: {"token": "t", "expiry": at(seconds)}
                for i, seconds in enumerate(cars)},
        lock_used=False,
        global_expiry=at(expires_in),
        _lock=mock.MagicMock(),
        _handle_pending_login=lambda: pending_login,
        _get_foreground_activity=lambda: front,
        _navigate_to_vehicle=mock.Mock(),
        _tokens_are_fresh=lambda: True,
    )
    relay._expected_token_expiries = lambda: _load("_expected_token_expiries", {})(relay)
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

    def test_the_car_that_left_the_screen_does_not_reopen_the_app(self):
        # Two cars take turns: the one that just left the screen has an
        # expired token, the one on screen a new one.  Nothing to renew.
        relay = _relay(expires_in=180, cars=(-5, 1795))
        self.assertEqual(self._reopen(relay), (False, []))

    def test_the_car_on_screen_running_out_reopens_the_app(self):
        relay = _relay(expires_in=180, cars=(-1800, -5))
        result, commands = self._reopen(relay)
        self.assertTrue(result)
        self.assertIn("am start", commands[1])


class WaitTests(unittest.TestCase):
    def _wait(self, expires_in):
        return _load("_next_keepalive_wait", {"datetime": datetime})(
            _relay(expires_in))

    def test_wakes_just_after_the_expiry(self):
        self.assertAlmostEqual(self._wait(60), 65, delta=1)

    def test_otherwise_keeps_the_normal_interval(self):
        for expires_in in (None, -30, 1000, 241):
            self.assertEqual(self._wait(expires_in), 180)

    def test_no_cycle_starts_in_the_minute_before_an_expiry(self):
        # The usual 3 minutes would start a cycle 20 s before this expiry,
        # and it would still be busy when the token runs out.
        self.assertAlmostEqual(self._wait(200), 205, delta=1)
        self.assertAlmostEqual(self._wait(240), 245, delta=1)

    def test_the_car_that_left_the_screen_does_not_set_the_pace(self):
        relay = _relay(expires_in=1000, cars=(-5, 1795))
        wait = _load("_next_keepalive_wait", {"datetime": datetime})(relay)
        self.assertEqual(wait, 180)
        relay = _relay(expires_in=1000, cars=(-5, 90))
        wait = _load("_next_keepalive_wait", {"datetime": datetime})(relay)
        self.assertAlmostEqual(wait, 95, delta=1)


if __name__ == "__main__":
    unittest.main()

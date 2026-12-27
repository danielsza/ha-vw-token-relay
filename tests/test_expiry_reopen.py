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
           cars=(), on_screen=None, swap_in=None, restart_in=None):
    """A relay whose global token expires in `expires_in` seconds and that
    holds one vehicle token per entry of `cars` (seconds until its expiry).
    `on_screen` is the number of the car the app is showing (None: not seen
    yet), `swap_in` the seconds until the vehicle swap is due (None: no
    swap to wait for), `restart_in` the seconds until the next planned
    restart of the app (None: none planned)."""
    def at(seconds):
        return None if seconds is None else datetime.now() + timedelta(seconds=seconds)

    relay = types.SimpleNamespace(
        tokens={"car%d" % i: {"token": "t", "expiry": at(seconds)}
                for i, seconds in enumerate(cars)},
        lock_used=False,
        global_expiry=at(expires_in),
        vehicle_ids=["car%d" % i for i in range(len(cars))],
        _lock=mock.MagicMock(),
        _on_screen_vid=None if on_screen is None else "car%d" % on_screen,
        _reopened_for=None,
        _hurried_for=None,
        _swap_vehicle_list=[],
        _swap_vehicle_index=0,
        _vehicle_swap_enabled=swap_in is not None,
        _vehicle_swap_interval=25,
        _last_vehicle_swap=(None if swap_in is None else
                            at(swap_in) - timedelta(minutes=25)),
        _handle_pending_login=lambda: pending_login,
        _get_foreground_activity=lambda: front,
        _navigate_to_vehicle=mock.Mock(),
        _tokens_are_fresh=lambda: True,
        _seconds_to_planned_restart=lambda: restart_in,
    )
    ns = {"datetime": datetime, "timedelta": timedelta}
    for name in ("_car_on_screen", "_expected_token_expiries",
                 "_next_swap_car", "_vehicle_swap_due",
                 "_seconds_to_vehicle_swap", "_late_for_cycle",
                 "_next_keepalive_wait"):
        setattr(relay, name, types.MethodType(_load(name, ns), relay))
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

    def test_also_when_the_other_car_holds_a_newer_token(self):
        # The app came back to a car with an older token: that one counts.
        relay = _relay(expires_in=180, cars=(-5, 600), on_screen=0)
        result, commands = self._reopen(relay)
        self.assertTrue(result)
        self.assertIn("am start", commands[1])
        relay = _relay(expires_in=180, cars=(-5, 600), on_screen=1)
        self.assertEqual(self._reopen(relay), (False, []))


class WaitTests(unittest.TestCase):
    def _wait(self, expires_in, **more):
        return _relay(expires_in, **more)._next_keepalive_wait()

    def test_wakes_just_after_the_expiry(self):
        self.assertAlmostEqual(self._wait(60), 65, delta=1)

    def test_otherwise_keeps_the_normal_interval(self):
        for expires_in in (None, 1000, 241):
            self.assertEqual(self._wait(expires_in), 180)

    def test_no_cycle_starts_in_the_minute_before_an_expiry(self):
        # The usual 3 minutes would start a cycle 20 s before this expiry,
        # and it would still be busy when the token runs out.
        self.assertAlmostEqual(self._wait(200), 205, delta=1)
        self.assertAlmostEqual(self._wait(240), 245, delta=1)

    def test_the_car_that_left_the_screen_does_not_set_the_pace(self):
        self.assertEqual(self._wait(1000, cars=(-5, 1795)), 180)
        self.assertAlmostEqual(self._wait(1000, cars=(-5, 90)), 95, delta=1)

    def test_the_car_on_screen_sets_the_pace_not_the_newest_token(self):
        self.assertAlmostEqual(
            self._wait(1000, cars=(90, 1795), on_screen=0), 95, delta=1)
        self.assertEqual(self._wait(1000, cars=(90, 1795), on_screen=1), 180)

    def test_a_cycle_lands_on_the_vehicle_swap(self):
        cars = (300, -900)                               # 25 minutes into a turn
        self.assertAlmostEqual(self._wait(1000, cars=cars, swap_in=60), 61, delta=1)
        self.assertAlmostEqual(self._wait(1000, cars=cars, swap_in=235), 236, delta=1)
        self.assertEqual(self._wait(1000, cars=(900, -900), swap_in=600), 180)

    def test_whichever_comes_first(self):
        self.assertAlmostEqual(
            self._wait(40, cars=(300, -900), swap_in=100), 45, delta=1)
        self.assertAlmostEqual(
            self._wait(100, cars=(300, -900), swap_in=40), 41, delta=1)

    def test_a_cycle_lands_on_a_planned_restart_of_the_app(self):
        self.assertAlmostEqual(self._wait(1000, restart_in=60), 61, delta=1)
        self.assertAlmostEqual(self._wait(1000, restart_in=239), 240, delta=1)
        self.assertEqual(self._wait(1000, restart_in=600), 180)
        self.assertAlmostEqual(self._wait(40, restart_in=100), 45, delta=1)
        self.assertAlmostEqual(self._wait(100, restart_in=40), 41, delta=1)

    def test_no_swap_to_wait_for(self):
        relay = _relay(1000, cars=(900, -900), swap_in=30)
        relay._vehicle_swap_enabled = False
        self.assertEqual(relay._next_keepalive_wait(), 180)
        relay = _relay(1000, cars=(900,), swap_in=30)    # one car
        self.assertEqual(relay._next_keepalive_wait(), 180)
        relay = _relay(1000, cars=(900, -900), swap_in=30)
        relay._last_vehicle_swap = None                  # none done yet
        self.assertEqual(relay._next_keepalive_wait(), 180)

    def test_a_token_that_ran_out_during_a_cycle_gets_one_at_once(self):
        relay = _relay(-30)
        self.assertEqual(relay._next_keepalive_wait(), 2)
        self.assertEqual(relay._next_keepalive_wait(), 180)      # once
        relay = _relay(-30)
        relay._reopened_for = relay.global_expiry                # had its reopen
        self.assertEqual(relay._next_keepalive_wait(), 180)

    def test_so_does_a_swap_that_came_due_during_a_cycle(self):
        relay = _relay(1000, cars=(280, -900), swap_in=-20)
        self.assertEqual(relay._next_keepalive_wait(), 2)
        self.assertEqual(relay._next_keepalive_wait(), 180)      # once

    def test_each_new_thing_that_comes_due_gets_its_own(self):
        relay = _relay(1000, cars=(280, -900), swap_in=-20)
        self.assertEqual(relay._next_keepalive_wait(), 2)        # the swap
        relay.global_expiry = datetime.now() - timedelta(seconds=3)
        self.assertEqual(relay._next_keepalive_wait(), 2)        # and the token
        self.assertEqual(relay._next_keepalive_wait(), 180)


if __name__ == "__main__":
    unittest.main()

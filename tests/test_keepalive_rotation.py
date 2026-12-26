"""The keepalive must leave a healthy app alone while two cars take turns.

The VW app holds a vehicle token for the car it is showing, and the relay
moves it to the other car every 30 minutes.  A vehicle token lives 30
minutes, so the car that is not on screen has an expired token until its
next turn.  That is how the rotation works.

Up to v1.61.11 the keepalive counted that token as a failure.  Seen in the
log of 2026-12-26, in every 30-minute cycle of the night:

    T+0:00  vehicle swap, new vehicle token
    T+3     global token expires, the app is reopened and renews it
    T+16    "No fresh tokens after wake — force-restarting VW app" (attempt 1)
    T+23    the same again (attempt 2)
    T+30    vehicle swap, and the count starts over

and the evening before, when a third attempt got in before the swap,
"Persistent auth failure — attempting auto re-login" on an app that was
logged in.

These tests run the real keepalive loop against a simulated phone, with a
clock that only moves when the code waits.
"""
import ast
import json
import random
import threading
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"

BUZZ = "702b3cc5-0000-0000-0000-000000000000"
ATLAS = "90bf07c5-0000-0000-0000-000000000000"
START = datetime(2026, 12, 26, 1, 0, 0)
TOKEN_LIFE = timedelta(minutes=30)

# What the real steps take on the phone (from the log of 2026-12-26).
WAKE_SECONDS = 12
RESTART_SECONDS = 59
SWAP_SECONDS = 23

REAL_METHODS = (
    "_keepalive_loop", "_expected_token_expiries", "_refresh_due",
    "_expected_token_expired", "_expected_token_overdue", "_tokens_are_fresh",
    "_token_pipeline_active",
    "_next_keepalive_wait", "_reopen_app_if_expired", "_get_valid_token",
    "_publish_pipeline_health",
)


def _functions(source):
    tree = ast.parse(source)
    return {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


class Phone:
    """The relay object as the keepalive sees it, with a simulated VW app.

    The token logic and the loop are the real code.  Everything that would
    touch the phone is replaced by what the app is known to do:

    - a vehicle swap brings a 30-minute token for the next car;
    - reopening or restarting the app renews the global token if it has
      expired, and the token of the car on screen if that has expired;
    - nothing renews a token that is still valid.
    """

    def __init__(self, source=None, cars=(BUZZ, ATLAS), swap_works=True,
                 app_renews=True, jitter=None):
        self.now = START
        self.jitter = jitter      # a random.Random: steps take 0.5x to 2x as long
        self.events = []          # (minutes since START, what happened)
        self.requests = []        # URLs of the proactive validation
        self.health = []          # statuses published to pipeline_health
        self.swap_works = swap_works
        self.app_renews = app_renews
        self.cars = list(cars)
        self.on_screen = self.cars[0]
        self.turn = 0             # the relay's own count of whose turn it is
        self.end = START

        # ── state the loop reads ──
        self.tokens = {car: {"token": "t-" + car[:4], "expiry": START - timedelta(seconds=1)}
                       for car in self.cars}
        self.tokens[self.on_screen]["expiry"] = START + TOKEN_LIFE
        self.global_token = "global"
        self.global_expiry = START + timedelta(minutes=3)
        self.id_token = "id"
        self.user_id = "user"
        self.refresh_token = "refresh"
        self.code_verifier = "verifier"
        self.google_email = self.google_password = None
        self.session = self.script = object()
        self.mqttc = types.SimpleNamespace(publish=self._publish)
        self._lock = threading.RLock()
        self._maintenance = threading.Event()
        self._recovery_event = types.SimpleNamespace(
            wait=lambda timeout=None: self._advance(timeout or 0),
            clear=lambda: None)
        self._last_token_time = START
        self._last_vehicle_swap = START
        self._started_at = START
        self._reopened_for = None
        self._last_recovery_time = None
        self._last_successful_api_call = None
        self._last_login_screen_seen = None
        self._login_flow_active = None
        self._phone_down_since = None
        self._pif_reboot_cooldown = None
        self._prev_frida_diag = None
        for flag in ("_auto_pause_notified", "_auto_paused", "_keepalive_recovering",
                     "_phone_down_notified", "_phone_recovery_in_progress",
                     "_playstore_recovery_attempted", "_playstore_signin_attempted",
                     "_starvation_notified", "_starvation_recovery_active"):
            setattr(self, flag, False)
        for counter in ("_consecutive_api_failures", "_consecutive_login_failures",
                        "_consecutive_starvation_recoveries", "_pif_fix_attempts",
                        "_recovery_attempts_since_success"):
            setattr(self, counter, 0)

        # ── the real code ──
        clock = self

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock.now

        self.log = mock.Mock()
        ns = {
            "datetime": Clock, "timedelta": timedelta, "json": json,
            "threading": threading, "log": self.log,
            "time": types.SimpleNamespace(sleep=self._advance),
            "subprocess": types.SimpleNamespace(run=lambda *a, **k: None),
            "MQTT_TOPIC_PREFIX": "vw", "BASE_URL": "https://vw.example",
            "VW_PACKAGE": "com.vw.carnet.releaseca",
            "HTTPError": type("HTTPError", (Exception,), {}),
            "Request": self._request, "urlopen": self._urlopen,
        }
        defined = _functions(source if source is not None
                             else SRC.read_text(encoding="utf-8"))
        for name in REAL_METHODS + ("_token_expiries",):
            if name in defined:      # older sources lack some of them
                exec(compile(ast.Module(body=[defined[name]], type_ignores=[]),
                             str(SRC), "exec"), ns)
                setattr(self, name, types.MethodType(ns[name], self))

    # ── clock and records ──
    def _advance(self, seconds):
        self.now += timedelta(seconds=seconds)

    def _takes(self, seconds):
        """Let a step on the phone take its time, give or take."""
        if self.jitter is not None:
            seconds *= self.jitter.uniform(0.5, 2.0)
        self._advance(seconds)

    def _note(self, what):
        self.events.append((round((self.now - START).total_seconds() / 60, 1), what))

    def count(self, what):
        return sum(1 for _minute, event in self.events if event == what)

    def _publish(self, topic, payload=None, retain=False):
        if topic.endswith("/pipeline_health"):
            self.health.append(json.loads(payload)["status"])

    @property
    def _running(self):
        return self.now < self.end

    def run(self, minutes):
        self.end = self.now + timedelta(minutes=minutes)
        self._keepalive_loop()
        return self

    # ── the simulated app ──
    def _new_token(self, car=None):
        expiry = self.now + TOKEN_LIFE
        if car is None:
            self.global_expiry = expiry
        else:
            self.tokens[car]["expiry"] = expiry
        self._last_token_time = self.now

    def _app_started(self):
        """Opening the app renews what has run out, and nothing else."""
        if not self.app_renews:
            return
        if self.global_expiry <= self.now:
            self._new_token()
        if self.tokens[self.on_screen]["expiry"] <= self.now:
            self._new_token(self.on_screen)

    def _periodic_vehicle_swap(self):
        if len(self.cars) < 2 or self.now - self._last_vehicle_swap < TOKEN_LIFE:
            return
        self._last_vehicle_swap = self.now
        self.turn = (self.turn + 1) % len(self.cars)
        self._takes(10)
        if self.swap_works:
            self.on_screen = self.cars[self.turn]
            self._new_token(self.on_screen)
        self._takes(SWAP_SECONDS - 10)
        self._note("swap")

    def show(self, car):
        """The app ends up on another car in mid-turn (a command for that
        car, or a reopen that lands there).  The token it gets for it runs
        out together with the one it replaces, as seen on 2026-12-26:
        Atlas at 10:46 until 11:16, then Buzz at 10:53, also until 11:16."""
        self.tokens[car]["expiry"] = self.tokens[self.on_screen]["expiry"]
        self.on_screen = car
        self._last_token_time = self.now

    def _navigate_to_vehicle(self, target_vid=None):
        self._note("reopen")      # only _reopen_app_if_expired navigates here
        self._app_started()

    def _wake_app(self, target_vid=None):
        self._takes(WAKE_SECONDS)
        self._note("wake")

    def _wake_app_full_restart(self, target_vid=None):
        self._note("restart")
        self._takes(RESTART_SECONDS)
        self.session = self.script = object()
        self._app_started()

    def _auto_relogin(self):
        self._note("relogin")
        self._consecutive_login_failures += 1

    def _update_pif(self):
        self._note("pif update")

    def _refresh_google_account(self):
        self._note("google refresh")

    # ── everything else the loop touches ──
    def _request(self, url, method="GET", headers=None):
        self.requests.append((url, (headers or {}).get("Authorization")))
        return url

    def _urlopen(self, _request, timeout=None):
        return mock.MagicMock()

    _check_phone_health = staticmethod(lambda: {"service_count": 200})
    _is_phone_in_trouble = staticmethod(lambda _health: (False, "ok"))
    _frida_hooks_have_ssl_activity = staticmethod(lambda: True)
    _handle_pending_login = staticmethod(lambda: False)
    _get_foreground_activity = staticmethod(lambda: "com.vw.carnet.releaseca/.MainActivity")
    _get_api_headers = staticmethod(dict)
    _rehook_frida = _publish_tokens = _scan_shared_prefs_for_tokens = staticmethod(lambda: None)
    _fix_playstore_crash = staticmethod(lambda: False)


class TwoCarsTakingTurns(unittest.TestCase):
    def test_a_healthy_night_has_no_restart_and_no_relogin(self):
        phone = Phone().run(minutes=8 * 60)
        self.assertEqual(phone.count("restart"), 0, phone.events[:40])
        self.assertEqual(phone.count("relogin"), 0)
        self.assertEqual(phone._consecutive_login_failures, 0)

    def test_nor_when_the_steps_on_the_phone_take_longer_or_shorter(self):
        for seed in range(12):
            phone = Phone(jitter=random.Random(seed)).run(minutes=24 * 60)
            self.assertEqual(phone.count("restart"), 0, "seed %d" % seed)
            self.assertEqual(phone.count("relogin"), 0, "seed %d" % seed)
            self.assertEqual(set(phone.health), {"healthy"}, "seed %d" % seed)

    def test_the_tokens_are_still_renewed_on_time(self):
        phone = Phone().run(minutes=8 * 60)
        swaps = [minute for minute, event in phone.events if event == "swap"]
        self.assertEqual(len(swaps), 15)                 # minute 30, 60, ... 450
        for earlier, later in zip(swaps, swaps[1:]):
            self.assertAlmostEqual(later - earlier, 30, delta=1)
        # Each car in turn holds a token for its whole turn.
        self.assertGreater(phone.tokens[phone.on_screen]["expiry"], phone.now)
        self.assertGreater(phone.global_expiry, phone.now)

    def test_the_app_is_reopened_only_for_a_token_that_can_be_renewed(self):
        phone = Phone().run(minutes=95)
        reopens = [minute for minute, event in phone.events if event == "reopen"]
        # At the expiry of the global token (minute 3, 33, 63, 93), and not
        # also for the car that has just left the screen.
        self.assertEqual(len(reopens), 4, phone.events)
        for at, expected in zip(reopens, (3, 33, 63, 93)):
            self.assertAlmostEqual(at, expected, delta=1.5)

    def test_health_is_reported_healthy_all_night(self):
        phone = Phone().run(minutes=8 * 60)
        self.assertGreater(len(phone.health), 60)        # and reported at all
        self.assertEqual(set(phone.health), {"healthy"})

    def test_validation_uses_the_token_of_the_car_on_screen(self):
        phone = Phone().run(minutes=3 * 60)
        self.assertGreater(len(phone.requests), 10)
        cars = {url.rsplit("/", 1)[1] for url, _auth in phone.requests}
        self.assertEqual(cars, {BUZZ, ATLAS})            # each in its own turn
        for url, auth in phone.requests:
            car = url.rsplit("/", 1)[1]
            self.assertEqual(auth, "Bearer t-" + car[:4], "never the global token")

    def test_the_app_landing_on_the_other_car_in_mid_turn(self):
        phone = Phone().run(minutes=38)                  # Atlas's turn since 30
        self.assertEqual(phone.on_screen, ATLAS)
        phone.show(BUZZ)                                 # both tokens valid now
        phone.run(minutes=8 * 60)
        self.assertEqual(phone.count("restart"), 0, phone.events[:60])
        self.assertEqual(phone.count("relogin"), 0)
        self.assertEqual(set(phone.health), {"healthy"})

    def test_three_cars(self):
        third = "11111111-0000-0000-0000-000000000000"
        phone = Phone(cars=(BUZZ, ATLAS, third)).run(minutes=8 * 60)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("relogin"), 0)

    def test_one_car(self):
        phone = Phone(cars=(BUZZ,)).run(minutes=8 * 60)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("relogin"), 0)
        # No swap: the app is reopened for the vehicle token as well.
        self.assertGreater(phone.tokens[BUZZ]["expiry"], phone.now)


class OneCycle(unittest.TestCase):
    """A single keepalive cycle on a given set of tokens, with the swap and
    the app's own renewal switched off so the tokens stay as given."""

    def _cycle(self, on_screen, other, glob, last_token_min_ago=20):
        phone = Phone(swap_works=False, app_renews=False)
        phone._last_vehicle_swap = START          # no swap due in this cycle
        phone._reopened_for = "already tried"     # and no reopen
        phone._reopen_app_if_expired = lambda: False
        phone.tokens[BUZZ]["expiry"] = START + timedelta(minutes=on_screen)
        phone.tokens[ATLAS]["expiry"] = START + timedelta(minutes=other)
        phone.global_expiry = START + timedelta(minutes=glob)
        phone._last_token_time = START - timedelta(minutes=last_token_min_ago)
        return phone.run(minutes=0.01)            # the wait alone exceeds it

    def test_the_state_that_used_to_restart_the_app(self):
        # 16 minutes into a turn: the car on screen and the global token
        # are valid, the other car's token ran out 16 minutes ago, and the
        # last new token came 13 minutes ago.
        phone = self._cycle(on_screen=14, other=-16, glob=17, last_token_min_ago=13)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("wake"), 0)         # nothing to do at all

    def test_close_to_expiry_wakes_but_does_not_restart(self):
        phone = self._cycle(on_screen=8, other=-22, glob=11)
        self.assertEqual(phone.count("wake"), 1)
        self.assertEqual(phone.count("restart"), 0)

    def test_run_out_a_moment_ago_waits_for_its_renewal(self):
        # The swap or the reopen that renews it comes with the next cycle.
        phone = self._cycle(on_screen=-1, other=-31, glob=12)
        self.assertEqual(phone.count("restart"), 0)

    def test_run_out_and_not_renewed_restarts(self):
        phone = self._cycle(on_screen=-7, other=-37, glob=12)
        self.assertEqual(phone.count("restart"), 1)

    def test_global_token_run_out_and_not_renewed_restarts(self):
        phone = self._cycle(on_screen=12, other=-18, glob=-7)
        self.assertEqual(phone.count("restart"), 1)


class RealFailuresStillEscalate(unittest.TestCase):
    def test_a_global_token_that_is_not_renewed_gets_a_restart(self):
        phone = Phone(app_renews=False).run(minutes=25)
        restarts = [minute for minute, event in phone.events if event == "restart"]
        self.assertTrue(restarts, phone.events)
        # It ran out at minute 3 and gets 5 minutes for the gentle renewal.
        self.assertGreaterEqual(restarts[0], 8)
        self.assertLess(restarts[0], 13)

    def test_and_then_a_relogin(self):
        phone = Phone(app_renews=False).run(minutes=60)
        self.assertGreaterEqual(phone.count("restart"), 3)
        self.assertGreaterEqual(phone.count("relogin"), 1)

    def test_a_swap_that_brings_no_token_is_recovered_by_reopening(self):
        phone = Phone(swap_works=False).run(minutes=3 * 60)
        self.assertGreater(phone.tokens[phone.on_screen]["expiry"], phone.now)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("relogin"), 0)

    def test_health_turns_bad_when_tokens_are_gone(self):
        phone = Phone(app_renews=False, swap_works=False).run(minutes=90)
        self.assertTrue(phone.health)
        self.assertNotIn("healthy", phone.health[-3:])
        self.assertTrue({"critical", "dead"} & set(phone.health), phone.health)


class ExpectedTokens(unittest.TestCase):
    def _phone(self, buzz, atlas, glob):
        phone = Phone()
        phone.tokens[BUZZ]["expiry"] = START + timedelta(minutes=buzz)
        phone.tokens[ATLAS]["expiry"] = START + timedelta(minutes=atlas)
        phone.global_expiry = None if glob is None else START + timedelta(minutes=glob)
        return phone

    def test_only_the_newest_vehicle_token_counts(self):
        phone = self._phone(buzz=-20, atlas=25, glob=28)
        self.assertEqual(sorted(phone._expected_token_expiries()),
                         [START + timedelta(minutes=25), START + timedelta(minutes=28)])
        self.assertTrue(phone._tokens_are_fresh())
        self.assertFalse(phone._refresh_due())
        self.assertFalse(phone._expected_token_expired())

    def test_near_expiry_is_due_but_not_expired(self):
        phone = self._phone(buzz=-20, atlas=8, glob=28)
        self.assertFalse(phone._tokens_are_fresh())
        self.assertTrue(phone._refresh_due())
        self.assertFalse(phone._expected_token_expired())
        self.assertFalse(phone._expected_token_overdue())

    def test_the_car_on_screen_running_out_is_expired(self):
        phone = self._phone(buzz=-40, atlas=-1, glob=28)
        self.assertTrue(phone._expected_token_expired())
        self.assertFalse(phone._expected_token_overdue())    # not for 5 minutes
        self.assertFalse(phone._tokens_are_fresh())
        self.assertTrue(self._phone(buzz=-40, atlas=-6, glob=28)._expected_token_overdue())

    def test_an_expired_global_token_is_expired(self):
        phone = self._phone(buzz=-20, atlas=25, glob=-1)
        self.assertTrue(phone._expected_token_expired())
        self.assertFalse(phone._tokens_are_fresh())
        self.assertTrue(self._phone(buzz=-20, atlas=25, glob=-6)._expected_token_overdue())

    def test_no_tokens_at_all(self):
        phone = Phone()
        phone.tokens, phone.global_expiry = {}, None
        self.assertEqual(phone._expected_token_expiries(), [])
        self.assertFalse(phone._tokens_are_fresh())
        self.assertFalse(phone._refresh_due())
        self.assertFalse(phone._expected_token_expired())
        self.assertFalse(phone._expected_token_overdue())

    def test_global_token_only(self):
        phone = Phone()
        phone.tokens = {}
        phone.global_expiry = START + timedelta(minutes=25)
        self.assertTrue(phone._tokens_are_fresh())


if __name__ == "__main__":
    unittest.main()

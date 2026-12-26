"""The keepalive must leave a healthy app alone while two cars take turns.

The VW app renews a vehicle token only for the car it is showing, and the
relay moves it to the other car every 25 minutes.  A vehicle token lives 30
minutes, so the car that is not on screen has an expired token for most of
its wait.  That is how the rotation works.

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

What the app does, measured on 2026-12-26:

- while it shows a car it asks for that car's data every 10 seconds, with
  that car's token, and for no other car;
- bringing a car on screen whose token has run out gets it a full
  30-minute token, however much is left on the other car's token
  (12:24, 12:53 and 13:48, the last one exactly 25 minutes into a token);
- a car that still holds a valid token keeps it (12:27);
- a token that runs out while its car is on screen is not renewed (the
  requests stop half a minute before) until the app is reopened (12:16,
  14:18) or the car is picked again in the garage (13:23);
- reopening the app, and a swap, renew a global token that has run out
  (12:50, 14:20);
- a reopened app has so far come up on the car it last fetched a token
  for.  That is not the car it was showing when that car was picked
  with a token still valid: the app then came up on the previous car
  (12:50) or on the list of cars, where the relay picks the Atlas
  (14:51).

These tests run the real keepalive loop, the real swap and the real token
bookkeeping against a simulated phone that behaves like that, with a clock
that only moves when the code waits.
"""
import ast
import base64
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
THIRD = "11111111-0000-0000-0000-000000000000"
START = datetime(2026, 12, 26, 1, 0, 0)
TOKEN_LIFE = timedelta(minutes=30)

# What the real steps take on the phone (from the log of 2026-12-26).
WAKE_SECONDS = 12
RESTART_SECONDS = 59
SWAP_SECONDS = 23

REAL_METHODS = (
    "_keepalive_loop", "_periodic_vehicle_swap", "_store_token_from_header",
    "_car_on_screen", "_expected_token_expiries", "_refresh_due",
    "_expected_token_expired", "_expected_token_overdue", "_tokens_are_fresh",
    "_token_pipeline_active", "_next_swap_car", "_vehicle_swap_due",
    "_log_swap_waiting_for_token", "_seconds_to_vehicle_swap", "_late_for_cycle",
    "_next_keepalive_wait", "_reopen_app_if_expired", "_get_valid_token",
    "_publish_pipeline_health",
)


def _functions(source):
    tree = ast.parse(source)
    return {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


def _default_swap_minutes(source):
    """The swap interval the relay starts with."""
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Attribute)
                and node.targets[0].attr == "_vehicle_swap_interval"
                and isinstance(node.value, ast.Constant)):
            return node.value.value
    raise AssertionError("no default for _vehicle_swap_interval")


def _jwt(expiry, car=None):
    claims = {"exp": int(expiry.timestamp()), "sub": "user"}
    if car:
        claims["tid"] = car
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "h." + body + ".s"


class _Stop(Exception):
    """The simulated time is up."""


class Phone:
    """The relay object as the keepalive sees it, with a simulated VW app.

    The loop, the swap and the token bookkeeping are the real code.  The
    app is replaced by what it was measured to do (see the module text):
    `app` holds the expiry of the token the app has for each car, and the
    relay only learns of a token when the app sends a request with it.
    """

    def __init__(self, source=None, cars=(BUZZ, ATLAS), swap_works=True,
                 app_renews=True, jitter=None, flips=0.0, swap_minutes=None,
                 tokens=None, global_minutes=3, on_screen=None):
        source = source if source is not None else SRC.read_text(encoding="utf-8")
        self.now = START
        self.end = START
        self.jitter = jitter      # a random.Random: steps take 0.5x to 2x as long
        self.flips = flips        # chance that a reopened app comes up on another car
        self.chance = random.Random(7)
        self.swap_works = swap_works
        self.app_renews = app_renews
        self.events = []          # (minutes since START, what happened)
        self.requests = []        # (url, Authorization) of the proactive validation
        self.health = []          # statuses published to pipeline_health
        self.issued = []          # (minute, car) for every vehicle token the app fetched
        self.swapped_to = []      # the car each swap asked for
        self.empty_swaps = 0      # swaps that brought the car no new token
        self.cycles = []          # minute of every keepalive cycle that got to the swap
        self.longest_dark = 0.0   # seconds the car on screen was without a token
        self.longest_global_dark = 0.0

        # ── the app ──
        self.cars = list(cars)
        self.on_screen = on_screen or self.cars[0]
        self.last_fetched = self.on_screen
        self.screen_since = START
        self.dark_since = None
        # Minutes from START until each token runs out (negative: has).
        tokens = dict(tokens or {self.on_screen: 30})
        self.app = {car: START + timedelta(minutes=tokens.get(car, -1))
                    for car in self.cars}
        self.app_global = START + timedelta(minutes=global_minutes)

        # ── state the relay keeps ──
        self.tokens = {}
        self.vehicle_ids = list(self.cars)      # known from the garage
        self.global_token = None
        self.global_expiry = None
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
            wait=self._wait, clear=lambda: None)
        self.cycles_left = None
        self._on_screen_vid = None
        self._hurried_for = None
        self._reopened_for = None
        self._swap_postponed_for = None
        self._vehicle_swap_enabled = True
        self._vehicle_swap_interval = (swap_minutes if swap_minutes is not None
                                       else _default_swap_minutes(source))
        self._swap_vehicle_list = []
        self._swap_vehicle_index = 0
        self._last_vehicle_swap = START
        self._last_token_time = None
        self._started_at = START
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
            "base64": base64, "threading": threading, "log": self.log,
            "time": types.SimpleNamespace(sleep=self._advance),
            "subprocess": types.SimpleNamespace(run=lambda *a, **k: None),
            "MQTT_TOPIC_PREFIX": "vw", "BASE_URL": "https://vw.example",
            "VW_PACKAGE": "com.vw.carnet.releaseca",
            "HTTPError": type("HTTPError", (Exception,), {}),
            "Request": self._request, "urlopen": self._urlopen,
        }
        defined = _functions(source)
        for name in REAL_METHODS + ("_token_expiries",):
            if name in defined:      # older sources lack some of them
                exec(compile(ast.Module(body=[defined[name]], type_ignores=[]),
                             str(SRC), "exec"), ns)
                setattr(self, name, types.MethodType(ns[name], self))
        real_swap = self._periodic_vehicle_swap

        def counted_swap(**how):
            self.cycles.append(self._minute())
            if self.swap_allowed:
                real_swap(**how)
        self.swap_allowed = True  # False: something else holds the screen
        self._periodic_vehicle_swap = counted_swap

        # The relay has just attached.  It holds the tokens it published
        # before (restored from MQTT) and sees the app's current requests.
        self._capture(_jwt(self.app_global), "token_response")
        for car in self.cars:
            if self.app[car] > self.now:
                self._capture(_jwt(self.app[car], car), "mqtt_retained")
        self._app_requests()

    # ── clock and records ──
    def _advance(self, seconds):
        self.now += timedelta(seconds=seconds)
        self._watch()
        self._app_requests()

    def _watch(self):
        """Keep count of how long the tokens in use have been missing."""
        expiry = self.app[self.on_screen]
        if expiry > self.now:
            self.dark_since = None
        else:
            if self.dark_since is None:
                self.dark_since = max(expiry, self.screen_since)
            self.longest_dark = max(
                self.longest_dark, (self.now - self.dark_since).total_seconds())
        if self.app_global <= self.now:
            self.longest_global_dark = max(
                self.longest_global_dark, (self.now - self.app_global).total_seconds())

    def _takes(self, seconds):
        """Let a step on the phone take its time, give or take."""
        if self.jitter is not None:
            seconds *= self.jitter.uniform(0.5, 2.0)
        self._advance(seconds)

    def _minute(self):
        return round((self.now - START).total_seconds() / 60, 1)

    def _note(self, what):
        self.events.append((self._minute(), what))

    def count(self, what):
        return sum(1 for _minute, event in self.events if event == what)

    def at(self, what):
        return [minute for minute, event in self.events if event == what]

    def _publish(self, topic, payload=None, retain=False):
        if topic.endswith("/pipeline_health"):
            self.health.append(json.loads(payload)["status"])

    _running = True

    def _wait(self, timeout=None):
        """The keepalive waits for its next cycle.  The simulation stops
        here, between cycles, when its time is up."""
        if self.cycles_left is not None:
            if self.cycles_left == 0:
                raise _Stop
            self.cycles_left -= 1
        elif self.now + timedelta(seconds=timeout or 0) >= self.end:
            self._advance(max(0.0, (self.end - self.now).total_seconds()))
            raise _Stop
        self._advance(timeout or 0)

    def run(self, minutes=None, cycles=None):
        """Run the keepalive for so many minutes, or so many cycles."""
        self.cycles_left = cycles
        if cycles is None:
            self.end = self.now + timedelta(minutes=minutes)
        try:
            self._keepalive_loop()
        except _Stop:
            pass
        return self

    # ── the simulated app ──
    def _capture(self, token, url):
        """One request of the app as the Frida agent reports it."""
        self._store_token_from_header(token, url)

    def _app_requests(self):
        """On a car's screen the app keeps asking for that car's data, as
        long as it holds a valid token for it."""
        car = self.on_screen
        if self.app[car] > self.now:
            self._capture(_jwt(self.app[car], car),
                          "https://vw.example/rvs/v1/vehicle/" + car)

    def _app_loads_garage(self):
        """The garage request renews a global token that has run out."""
        if self.app_renews and self.app_global <= self.now:
            self.app_global = self.now + TOKEN_LIFE
            self._capture(_jwt(self.app_global), "token_response")

    def _app_shows(self, car):
        """A car comes on screen: the app fetches a token for it unless it
        still holds a valid one."""
        if car != self.on_screen:
            self.on_screen = car
            self.screen_since = self.now
            self.dark_since = None
        if self.app[car] <= self.now and self.app_renews:
            self.app[car] = self.now + TOKEN_LIFE
            self.last_fetched = car
            self.issued.append((self._minute(), car))
        self._watch()
        self._app_requests()

    def _app_started(self):
        """The app is opened: it loads the garage and comes up on the car
        it last fetched a token for, or now and then on another one."""
        self._app_loads_garage()
        car = self.last_fetched
        if len(self.cars) > 1 and self.chance.random() < self.flips:
            car = self.chance.choice([c for c in self.cars if c != car])
        if car != self.on_screen:
            self._note("other car")
        self._app_shows(car)

    def show(self, car):
        """Something outside the rotation picks a car in the garage (a
        command for that car, a hand on the phone)."""
        self._app_loads_garage()
        self._app_shows(car)

    def _switch_vehicle(self, target_vid=None):
        self.swapped_to.append(target_vid)
        self._takes(10)
        before = len(self.issued)
        if self.swap_works:
            self._app_loads_garage()
            self._app_shows(target_vid)
        self.empty_swaps += len(self.issued) == before
        self._takes(SWAP_SECONDS - 10)
        self._note("swap")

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
            self.assertEqual(phone.longest_dark, 0.0, "seed %d" % seed)
            self.assertLess(phone.longest_global_dark, 90, "seed %d" % seed)

    def test_the_relay_starts_with_a_swap_every_25_minutes(self):
        self.assertEqual(_default_swap_minutes(SRC.read_text(encoding="utf-8")), 25)

    def test_the_swap_comes_on_time_and_before_the_token_runs_out(self):
        phone = Phone().run(minutes=8 * 60)
        swaps = phone.at("swap")
        self.assertGreaterEqual(len(swaps), 18)          # minute 25, 50, ...
        for earlier, later in zip(swaps, swaps[1:]):
            self.assertAlmostEqual(later - earlier, 25, delta=1.5)
        # The car on screen always had a token: the next car got its own
        # while the old one still had minutes to run.
        self.assertEqual(phone.longest_dark, 0.0)

    def test_every_swap_brings_a_full_token(self):
        phone = Phone().run(minutes=8 * 60)
        self.assertGreaterEqual(len(phone.issued), 18)
        cars = [car for _minute, car in phone.issued]
        for earlier, later in zip(cars, cars[1:]):
            self.assertNotEqual(earlier, later)          # strictly taking turns
        self.assertEqual(len(phone.issued), phone.count("swap"))
        self.assertEqual(phone.empty_swaps, 0)

    def test_no_wake_follows_a_swap(self):
        # The swap is the renewal: the car it brought has a new token, and
        # the token of the car that left is no longer waited for.  (The
        # global token is good until minute 50 here.)
        phone = Phone(global_minutes=20).run(minutes=28)
        self.assertEqual(phone.swapped_to, [ATLAS])
        self.assertAlmostEqual(phone.at("swap")[0], 25.4, delta=0.2)
        self.assertEqual([w for w in phone.at("wake") if w > 25], [])

    def test_the_app_is_reopened_only_for_the_global_token(self):
        phone = Phone().run(minutes=95)
        # At its expiry (minute 3, 33, 63, 93).  Not for the car that has
        # left the screen, and not for the car on screen, which the swap
        # replaces before its token runs out.
        reopens = phone.at("reopen")
        self.assertEqual(len(reopens), 4, phone.events)
        for at, expected in zip(reopens, (3, 33, 63, 93)):
            self.assertAlmostEqual(at, expected, delta=1.5)
        self.assertEqual(phone.count("other car"), 0)
        self.assertLess(phone.longest_global_dark, 30)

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
            claims = json.loads(base64.urlsafe_b64decode(auth.split(".")[1] + "=="))
            self.assertEqual(claims.get("tid"), car, "never the global token")

    def test_three_cars(self):
        phone = Phone(cars=(BUZZ, ATLAS, THIRD)).run(minutes=8 * 60)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("relogin"), 0)
        self.assertEqual(phone.longest_dark, 0.0)
        order = [car for _minute, car in phone.issued][:6]
        self.assertEqual(order, [ATLAS, THIRD, BUZZ, ATLAS, THIRD, BUZZ])

    def test_one_car(self):
        phone = Phone(cars=(BUZZ,)).run(minutes=8 * 60)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("relogin"), 0)
        self.assertEqual(phone.count("swap"), 0)
        # No swap: the app is reopened for the vehicle token as well.
        self.assertGreater(phone.tokens[BUZZ]["expiry"], phone.now)
        self.assertLess(phone.longest_dark, 60)

    def test_a_30_minute_rotation_still_works(self):
        phone = Phone(swap_minutes=30).run(minutes=8 * 60)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("relogin"), 0)
        self.assertEqual(set(phone.health), {"healthy"})
        self.assertLess(phone.longest_dark, 60)


class WorkThatComesDueDuringACycle(unittest.TestCase):
    """The swap every 25 minutes and the global token every 30 fall close
    together every few hours.  Whichever comes second gets a cycle of its
    own right away instead of waiting three minutes."""

    def test_a_swap_that_comes_due_during_a_reopen_follows_at_once(self):
        # Global token until minute 24.6: its reopen (and the wake after
        # it, the car on screen having 5 minutes left) is still busy when
        # the swap comes due at minute 25.
        phone = Phone(global_minutes=24.6).run(minutes=40)
        self.assertEqual(phone.count("reopen"), 1)
        self.assertLess(phone.at("swap")[0], 26.5, phone.events)
        self.assertEqual(phone.longest_dark, 0.0)

    def test_a_token_that_runs_out_during_a_swap_is_renewed_at_once(self):
        # Global token until minute 25.2: it runs out while the swap that
        # started at minute 25 is at work.
        for seconds_after in (5, 12, 20, 40):
            phone = Phone(global_minutes=25 + seconds_after / 60).run(minutes=40)
            self.assertLess(phone.longest_global_dark, 60, seconds_after)
            self.assertEqual(phone.count("restart"), 0)

    def test_it_is_tried_once_then_the_usual_rhythm_applies(self):
        # A swap that cannot be done (a remote start holds the screen)
        # must not make the keepalive spin.
        phone = Phone(global_minutes=20)
        phone.swap_allowed = False
        phone.run(minutes=29.5)
        # Due at minute 25: the cycle that lands on it, one more as soon
        # as that one is through, then the usual rhythm.
        after_due = [c for c in phone.cycles if c >= 25]
        self.assertEqual(len(after_due), 2, phone.cycles)
        self.assertLess(after_due[1] - after_due[0], 1.0)
        self.assertEqual(phone.swapped_to, [])

    def test_and_done_with_the_next_cycle_that_can(self):
        phone = Phone(global_minutes=20)
        phone.swap_allowed = False
        phone.run(minutes=26.5)
        phone.swap_allowed = True
        phone.run(minutes=4.5)
        # With the cycle that lands on the Buzz token's end at minute 30:
        # the swap goes first, and the Atlas has its token 10 seconds on.
        self.assertEqual(phone.swapped_to, [ATLAS])
        self.assertLess(phone.longest_dark, 30)
        self.assertEqual(phone.count("reopen"), 1)       # the one at minute 20

    def test_nothing_due_nothing_hurried(self):
        phone = Phone(global_minutes=20)
        self.assertEqual(phone._late_for_cycle(), ())
        self.assertEqual(phone._next_keepalive_wait(), 180)
        self.assertIsNone(phone._hurried_for)

    def test_what_is_due_at_the_start_waits_for_the_first_cycle_as_before(self):
        # The relay starts while the rest of it is still setting up: the
        # first cycle keeps its distance, whatever is waiting.
        phone = Phone(global_minutes=-2)
        phone._last_vehicle_swap = START - timedelta(minutes=40)
        self.assertEqual(len(phone._late_for_cycle()), 2)
        phone.run(cycles=1)
        self.assertEqual(phone.cycles, [3.0])
        self.assertEqual(phone.swapped_to, [ATLAS])


class TheAppEndsUpOnAnotherCar(unittest.TestCase):
    """The relay goes by the car the app is showing, not by its own count
    of turns and not by which token is newest."""

    def test_a_car_comes_back_on_screen_with_an_older_token(self):
        # Like 12:24 to 12:50 on 2026-12-26.  Minute 5: the Buzz is on
        # screen (token until 30).  The Atlas is brought up and gets a
        # token until 35, then the Buzz comes back and keeps its older
        # token.  That token runs out first, on screen.
        phone = Phone(swap_minutes=120).run(minutes=5)
        phone.show(ATLAS)
        phone.show(BUZZ)
        self.assertEqual(phone._car_on_screen(), BUZZ)
        self.assertEqual(phone._expected_token_expiries()[0], phone.tokens[BUZZ]["expiry"])
        self.assertLess(phone.tokens[BUZZ]["expiry"], phone.tokens[ATLAS]["expiry"])
        phone.run(minutes=40)
        # The relay reopened the app right after it ran out at minute 30,
        # and has followed the app to the car it came up on.
        self.assertAlmostEqual(phone.at("reopen")[1], 30, delta=0.5)
        self.assertEqual(phone._car_on_screen(), phone.on_screen)
        self.assertGreater(phone.app[phone.on_screen], phone.now)
        self.assertLess(phone.longest_dark, 60)
        self.assertEqual(phone.count("restart"), 0)

    def test_the_swap_moves_on_from_the_car_on_screen(self):
        phone = Phone().run(minutes=20)                  # the Buzz's turn
        phone.show(ATLAS)                                # ... but the Atlas is up
        phone.run(minutes=12)                            # swap due at minute 25
        self.assertEqual(phone.swapped_to, [BUZZ])       # not "to the Atlas" again
        self.assertEqual(phone.on_screen, BUZZ)

    def test_a_car_that_still_holds_a_token_waits_until_it_has_run_out(self):
        # 14:20 on 2026-12-26: the Atlas comes on screen with a new token
        # while the Buzz holds one for another 28 minutes.  A swap after
        # 25 minutes would bring the Buzz no token, and its old one would
        # run out on screen 3 minutes later.
        phone = Phone(on_screen=ATLAS, tokens={ATLAS: 30, BUZZ: 28}, global_minutes=30)
        phone.run(minutes=27)
        self.assertEqual(phone.swapped_to, [])           # due at 25, waiting
        self.assertEqual(phone.count("wake"), 2)         # no more than usual
        phone.run(minutes=60)
        swaps = phone.at("swap")
        self.assertAlmostEqual(swaps[0], 28.4, delta=0.3)    # token out at 28
        self.assertAlmostEqual(swaps[1], 53.4, delta=0.3)    # 25 minutes on
        self.assertEqual(phone.swapped_to[:2], [BUZZ, ATLAS])
        self.assertEqual(phone.empty_swaps, 0)
        self.assertEqual(phone.longest_dark, 0.0)
        self.assertEqual(phone.count("other car"), 0)

    def test_it_says_so_once(self):
        # Several cycles pass between minute 25 and the Buzz token's end.
        phone = Phone(on_screen=ATLAS, tokens={ATLAS: 29, BUZZ: 12}, global_minutes=29)
        phone._last_vehicle_swap = START - timedelta(minutes=25)
        phone.run(minutes=11.9)
        self.assertEqual(len([c for c in phone.cycles if c < 12]), 3)
        said = [c for c in phone.log.info.call_args_list if "still holds a token" in c.args[0]]
        self.assertEqual(len(said), 1, phone.log.info.call_args_list)
        self.assertEqual(said[0].args[1:], (BUZZ[:8], "01:12:00"))
        self.assertEqual(phone.swapped_to, [])
        phone.run(minutes=1)
        self.assertEqual(phone.swapped_to, [BUZZ])

    def test_a_swap_asked_for_by_hand_goes_at_once_and_to_the_other_car(self):
        # vw/cmd/vehicle_swap "now".  At 12:52 on 2026-12-26 it "swapped"
        # to the Buzz while the Buzz was on screen.
        phone = Phone().run(minutes=10)
        phone.show(ATLAS)                                # the Buzz: token until 30
        phone._periodic_vehicle_swap()
        self.assertEqual(phone.swapped_to, [])           # not of its own accord
        phone._periodic_vehicle_swap(force=True)
        self.assertEqual(phone.swapped_to, [BUZZ])

    def test_a_reopened_app_that_comes_up_on_another_car(self):
        for flips in (0.3, 1.0):
            for seed in range(6):
                phone = Phone(flips=flips, jitter=random.Random(seed))
                phone.chance = random.Random(seed)
                phone.run(minutes=24 * 60)
                self.assertGreater(phone.count("other car"), 5)
                self.assertEqual(phone.count("restart"), 0, (flips, seed))
                self.assertEqual(phone.count("relogin"), 0, (flips, seed))
                self.assertEqual(set(phone.health), {"healthy"}, (flips, seed))
                # A token that runs out on screen is renewed within the
                # minute, by the reopen that follows its expiry.
                self.assertLess(phone.longest_dark, 90, (flips, seed))
                self.assertLess(phone.longest_global_dark, 90, (flips, seed))

    def test_from_any_starting_point_it_settles_into_the_rotation(self):
        # After a restart of the relay or the app the tokens can be in
        # any state.  (On 2026-12-26 at 14:20: Atlas on screen with a new
        # token, the Buzz holding one for another 28 minutes.)
        mix = random.Random(2026)
        for trial in range(40):
            on_screen = mix.choice([BUZZ, ATLAS])
            phone = Phone(
                on_screen=on_screen,
                tokens={BUZZ: mix.uniform(-20, 30), ATLAS: mix.uniform(-20, 30),
                        on_screen: mix.uniform(1, 30)},
                global_minutes=mix.uniform(1, 30),
                jitter=random.Random(trial))
            # A relay that has just started has not swapped yet and does
            # so with its first cycle; one that has been running, when due.
            phone._last_vehicle_swap = mix.choice(
                [None, START - timedelta(minutes=mix.uniform(0, 25))])
            phone.run(minutes=6 * 60)
            self.assertEqual(phone.count("restart"), 0, trial)
            self.assertEqual(phone.count("relogin"), 0, trial)
            self.assertEqual(set(phone.health), {"healthy"}, trial)
            self.assertLess(phone.longest_dark, 90, trial)
            self.assertLess(phone.longest_global_dark, 90, trial)
            # Every swap brings the next car a new token, from the first.
            self.assertGreaterEqual(phone.count("swap"), 12, trial)
            self.assertEqual(phone.empty_swaps, 0, trial)
            self.assertEqual(phone.count("other car"), 0, trial)

    def test_before_the_first_request_the_newest_token_is_taken(self):
        phone = Phone()
        phone._on_screen_vid = None
        phone.tokens[ATLAS] = {"token": "t", "expiry": START + timedelta(minutes=40)}
        self.assertEqual(phone._car_on_screen(), ATLAS)
        phone.tokens.clear()
        self.assertIsNone(phone._car_on_screen())

    def test_a_restored_token_is_not_a_car_on_screen(self):
        phone = Phone()
        phone._capture(_jwt(START + TOKEN_LIFE, ATLAS), "mqtt_retained")
        phone._capture(_jwt(START + TOKEN_LIFE, ATLAS), "shared_prefs")
        self.assertEqual(phone._on_screen_vid, BUZZ)
        phone._capture(_jwt(START + TOKEN_LIFE, ATLAS),
                       "https://vw.example/rvs/v1/location/vehicle/" + ATLAS)
        self.assertEqual(phone._on_screen_vid, ATLAS)

    def test_a_request_with_the_global_token_says_nothing_about_the_car(self):
        phone = Phone()
        phone._capture(_jwt(START + TOKEN_LIFE), "https://vw.example/account/v1/garage")
        self.assertEqual(phone._on_screen_vid, BUZZ)


class OneCycle(unittest.TestCase):
    """A single keepalive cycle on a given set of tokens, with the swap and
    the app's own renewal switched off so the tokens stay as given."""

    def _cycle(self, on_screen, other, glob, last_token_min_ago=20):
        phone = Phone(swap_works=False, app_renews=False, swap_minutes=600)
        phone._reopen_app_if_expired = lambda: False     # no reopen either
        phone.app[BUZZ] = START + timedelta(minutes=on_screen)
        phone.tokens[BUZZ] = {"token": "b", "expiry": phone.app[BUZZ]}
        phone.tokens[ATLAS] = {"token": "a", "expiry": START + timedelta(minutes=other)}
        phone.global_expiry = phone.app_global = START + timedelta(minutes=glob)
        phone._last_token_time = START - timedelta(minutes=last_token_min_ago)
        return phone.run(cycles=1)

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

    def test_a_newer_token_of_the_other_car_does_not_hide_the_one_on_screen(self):
        phone = self._cycle(on_screen=-7, other=20, glob=12)
        self.assertEqual(phone.count("restart"), 1)


class RealFailuresStillEscalate(unittest.TestCase):
    def test_a_global_token_that_is_not_renewed_gets_a_restart(self):
        phone = Phone(app_renews=False).run(minutes=25)
        restarts = phone.at("restart")
        self.assertTrue(restarts, phone.events)
        # It ran out at minute 3 and gets 5 minutes for the gentle renewal.
        self.assertGreaterEqual(restarts[0], 8)
        self.assertLess(restarts[0], 13)

    def test_and_then_a_relogin(self):
        phone = Phone(app_renews=False).run(minutes=60)
        self.assertGreaterEqual(phone.count("restart"), 3)
        self.assertGreaterEqual(phone.count("relogin"), 1)

    def test_a_swap_that_does_not_happen_is_made_up_for_by_reopening(self):
        phone = Phone(swap_works=False).run(minutes=3 * 60)
        self.assertEqual(phone.on_screen, BUZZ)          # never left the screen
        self.assertGreater(phone.app[BUZZ], phone.now)   # and kept a token
        self.assertLess(phone.longest_dark, 90)
        self.assertEqual(phone.count("restart"), 0)
        self.assertEqual(phone.count("relogin"), 0)

    def test_health_turns_bad_when_tokens_are_gone(self):
        phone = Phone(app_renews=False, swap_works=False).run(minutes=90)
        self.assertTrue(phone.health)
        self.assertNotIn("healthy", phone.health[-3:])
        self.assertTrue({"critical", "dead"} & set(phone.health), phone.health)


class ExpectedTokens(unittest.TestCase):
    def _phone(self, buzz, atlas, glob, on_screen=ATLAS):
        phone = Phone()
        phone.tokens[BUZZ] = {"token": "b", "expiry": START + timedelta(minutes=buzz)}
        phone.tokens[ATLAS] = {"token": "a", "expiry": START + timedelta(minutes=atlas)}
        phone.global_expiry = None if glob is None else START + timedelta(minutes=glob)
        phone._on_screen_vid = on_screen
        return phone

    def test_only_the_car_on_screen_counts(self):
        phone = self._phone(buzz=-20, atlas=25, glob=28)
        self.assertEqual(sorted(phone._expected_token_expiries()),
                         [START + timedelta(minutes=25), START + timedelta(minutes=28)])
        self.assertTrue(phone._tokens_are_fresh())
        self.assertFalse(phone._refresh_due())
        self.assertFalse(phone._expected_token_expired())

    def test_even_when_the_other_car_holds_the_newer_token(self):
        phone = self._phone(buzz=28, atlas=3, glob=25)
        self.assertIn(START + timedelta(minutes=3), phone._expected_token_expiries())
        self.assertNotIn(START + timedelta(minutes=28), phone._expected_token_expiries())
        self.assertTrue(phone._refresh_due())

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

    def test_health_names_the_car_on_screen(self):
        phone = self._phone(buzz=-20, atlas=25, glob=28)
        sent = []
        phone.mqttc = types.SimpleNamespace(
            publish=lambda topic, payload=None, retain=False: sent.append(json.loads(payload)))
        phone._publish_pipeline_health()
        self.assertEqual(sent[0]["on_screen"], ATLAS)
        self.assertTrue(sent[0]["tokens_valid"])


if __name__ == "__main__":
    unittest.main()

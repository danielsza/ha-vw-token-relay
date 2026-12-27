"""The planned restart of the VW app: its options, its times, and reading
the app's memory from the phone.

The restart itself, inside the keepalive loop, is tested with the simulated
phone in test_keepalive_rotation.py.  Here are the parts that only compute:
what the options mean, when a restart is due, and what the phone's answers
say.  Also here: what v1.61.15 took out of the add-on (the automatic flash
of a phone in fastboot mode, the built-in pairing values, VNC).
"""
import ast
import random
import re
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

ADDON = Path(__file__).parents[1] / "vw-token-relay"
SRC = ADDON / "rootfs/opt/vw_token_relay.py"
ENTRYPOINT = ADDON / "rootfs/opt/entrypoint.sh"
CONFIG = ADDON / "config.yaml"
VW = "com.vw.carnet.releaseca"

HELPERS = (
    "_parse_restart_days", "_parse_restart_time", "_restart_slot_at_or_before",
    "_restart_slot_after", "_parse_elapsed", "_parse_heap_size_mb",
    "_parse_heap_limit_mb", "_parse_app_memory", "_describe_app_memory",
    "_app_memory_tight", "_app_memory_filling",
)


def _load():
    """The module-level helpers and settings of the relay, without
    importing it (it needs frida and an MQTT broker)."""
    ns = {"re": re, "datetime": datetime, "timedelta": timedelta}
    for node in ast.parse(SRC.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef) and node.name in HELPERS:
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(SRC), "exec"), ns)
        elif (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
              and re.fullmatch(r"_?[A-Z][A-Z_]+", node.targets[0].id)):
            try:
                ns[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass                     # computed from the environment
    return ns


R = _load()

# What the phone answered on 2026-12-27 (Moto G15 Power, Android 15).
PS_LINE = "28298    21:04:08 619552 com.vw.carnet.releaseca"
DALVIK = "  Dalvik Heap    63986    63796        0        0    71236    81482    56906    24576"
TOTALS = "           TOTAL PSS:   354281            TOTAL RSS:   560648      TOTAL SWAP (KB):        0"
OBJECTS = "         AppContexts:      107           Activities:       41"
PHONE = "MemTotal:        7884668 kB\nMemAvailable:    4786072 kB"
READING = "\n".join([PS_LINE, "---", DALVIK, TOTALS, OBJECTS, "---", PHONE]) + "\n"
NOW = datetime(2026, 12, 27, 13, 29, 30)


class TheDaysOption(unittest.TestCase):
    def days(self, text):
        return sorted(R["_parse_restart_days"](text))

    def test_one_day(self):
        self.assertEqual(self.days("sun"), [6])
        self.assertEqual(self.days("Sunday"), [6])
        self.assertEqual(self.days(" MON "), [0])

    def test_several_days(self):
        self.assertEqual(self.days("mon,thu"), [0, 3])
        self.assertEqual(self.days("Mon, Thu"), [0, 3])
        self.assertEqual(self.days("tues thurs;sat"), [1, 3, 5])
        self.assertEqual(self.days("sun,sun"), [6])

    def test_every_day(self):
        self.assertEqual(self.days("daily"), list(range(7)))
        self.assertEqual(self.days("every day"), list(range(7)))

    def test_no_planned_restart(self):
        for text in ("off", "none", "never", "", "   ", None, "OFF"):
            self.assertEqual(self.days(text), [], repr(text))

    def test_anything_else_is_refused(self):
        for text in ("sunny", "weekly", "su", "1", "sun 03:00", "t", "day"):
            with self.assertRaises(ValueError, msg=text):
                R["_parse_restart_days"](text)


class TheTimeOption(unittest.TestCase):
    def test_hours_and_minutes(self):
        self.assertEqual(R["_parse_restart_time"]("03:00"), (3, 0))
        self.assertEqual(R["_parse_restart_time"]("3:00"), (3, 0))
        self.assertEqual(R["_parse_restart_time"](" 23:59 "), (23, 59))
        self.assertEqual(R["_parse_restart_time"]("0:05"), (0, 5))

    def test_anything_else_is_refused(self):
        for text in ("24:00", "3", "3:5", "03:60", "3am", "03.00", "", None):
            with self.assertRaises(ValueError, msg=repr(text)):
                R["_parse_restart_time"](text)


class WhenItIsDue(unittest.TestCase):
    SUNDAY, MON_THU, DAILY = frozenset({6}), frozenset({0, 3}), frozenset(range(7))

    def before(self, now, days, at=(3, 0)):
        return R["_restart_slot_at_or_before"](now, days, at)

    def after(self, now, days, at=(3, 0)):
        return R["_restart_slot_after"](now, days, at)

    def test_2026_12_27_is_a_sunday(self):
        self.assertEqual(datetime(2026, 12, 27).weekday(), 6)

    def test_weekly(self):
        sunday_3am = datetime(2026, 12, 27, 3, 0)
        self.assertEqual(self.before(sunday_3am, self.SUNDAY), sunday_3am)
        self.assertEqual(self.before(datetime(2026, 12, 27, 2, 59, 59), self.SUNDAY),
                         datetime(2026, 12, 20, 3, 0))
        self.assertEqual(self.before(datetime(2026, 12, 30, 12, 0), self.SUNDAY), sunday_3am)
        self.assertEqual(self.after(sunday_3am, self.SUNDAY), datetime(2027, 1, 3, 3, 0))
        self.assertEqual(self.after(datetime(2026, 12, 27, 2, 59, 59), self.SUNDAY), sunday_3am)

    def test_daily_across_the_turn_of_the_year(self):
        self.assertEqual(self.after(datetime(2026, 12, 31, 23, 0), self.DAILY),
                         datetime(2027, 1, 1, 3, 0))
        self.assertEqual(self.before(datetime(2027, 1, 1, 2, 0), self.DAILY),
                         datetime(2026, 12, 31, 3, 0))

    def test_two_days_a_week_at_another_time(self):
        friday = datetime(2026, 12, 25, 10, 0)
        self.assertEqual(self.before(friday, self.MON_THU, (4, 30)),
                         datetime(2026, 12, 24, 4, 30))
        self.assertEqual(self.after(friday, self.MON_THU, (4, 30)),
                         datetime(2026, 12, 28, 4, 30))

    def test_seconds_do_not_matter(self):
        now = datetime(2026, 12, 27, 3, 0, 1, 500)
        self.assertEqual(self.before(now, self.SUNDAY), datetime(2026, 12, 27, 3, 0))

    def test_no_days_no_restart(self):
        self.assertIsNone(self.before(NOW, frozenset()))
        self.assertIsNone(self.after(NOW, frozenset()))

    def test_every_moment_lies_between_two_of_them(self):
        chance = random.Random(11)
        for _ in range(500):
            now = datetime(2026, 1, 1) + timedelta(minutes=chance.randrange(2 * 366 * 24 * 60))
            days = frozenset(chance.sample(range(7), chance.randint(1, 7)))
            at = (chance.randrange(24), chance.randrange(60))
            before, after = self.before(now, days, at), self.after(now, days, at)
            self.assertLessEqual(before, now)
            self.assertGreater(after, now)
            self.assertLessEqual(after - before, timedelta(days=7))
            for slot in (before, after):
                self.assertIn(slot.weekday(), days)
                self.assertEqual((slot.hour, slot.minute, slot.second), at + (0,))


class WhatThePhoneSays(unittest.TestCase):
    def test_how_long_a_process_has_run(self):
        self.assertEqual(R["_parse_elapsed"]("41:07"), 41 * 60 + 7)
        self.assertEqual(R["_parse_elapsed"]("21:04:08"), 21 * 3600 + 4 * 60 + 8)
        self.assertEqual(R["_parse_elapsed"]("1-19:36:41"), 86400 + 19 * 3600 + 36 * 60 + 41)
        self.assertEqual(R["_parse_elapsed"]("12-00:00:00"), 12 * 86400)
        for text in ("", "ELAPSED", "1:2:3:4", None):
            self.assertIsNone(R["_parse_elapsed"](text), repr(text))

    def test_heap_sizes(self):
        self.assertEqual(R["_parse_heap_size_mb"]("512m"), 512)
        self.assertEqual(R["_parse_heap_size_mb"]("256M"), 256)
        self.assertEqual(R["_parse_heap_size_mb"]("1g"), 1024)
        self.assertEqual(R["_parse_heap_size_mb"]("268435456"), 256)
        self.assertEqual(R["_parse_heap_size_mb"]("524288k"), 512)
        for text in ("", "0", "lots", None):
            self.assertIsNone(R["_parse_heap_size_mb"](text), repr(text))

    def test_the_heap_limit_of_an_app_that_asks_for_a_large_heap(self):
        # heapsize, heapgrowthlimit, how often LARGE_HEAP is in its package dump
        self.assertEqual(R["_parse_heap_limit_mb"]("512m\n256m\n2\n"), 512)

    def test_of_any_other_app(self):
        self.assertEqual(R["_parse_heap_limit_mb"]("512m\n256m\n0\n"), 256)
        self.assertEqual(R["_parse_heap_limit_mb"]("512m\n\n0\n"), 512)   # no growth limit set

    def test_the_smaller_one_when_it_cannot_be_told(self):
        self.assertEqual(R["_parse_heap_limit_mb"]("512m\n256m\n"), 256)
        self.assertEqual(R["_parse_heap_limit_mb"]("512m\n256m\nerror: no package\n"), 256)
        self.assertIsNone(R["_parse_heap_limit_mb"](""))
        self.assertIsNone(R["_parse_heap_limit_mb"](None))

    def test_a_reading(self):
        mem = R["_parse_app_memory"](READING, VW, NOW)
        self.assertEqual(mem["pid"], 28298)
        self.assertEqual(mem["uptime_s"], 21 * 3600 + 4 * 60 + 8)
        self.assertEqual(mem["started_at"], datetime(2026, 12, 26, 16, 25, 22))
        self.assertEqual(mem["rss_mb"], 605.0)
        self.assertEqual(mem["java_heap_mb"], 55.6)       # Heap Alloc, 56906 kB
        self.assertEqual(mem["pss_mb"], 346.0)
        self.assertEqual(mem["activities"], 41)
        self.assertEqual(mem["phone_total_mb"], 7700)
        self.assertEqual(mem["phone_available_mb"], 4674)

    def test_an_app_that_is_not_running(self):
        self.assertIsNone(R["_parse_app_memory"]("---\n---\n" + PHONE, VW, NOW))
        self.assertIsNone(R["_parse_app_memory"]("", VW, NOW))
        self.assertIsNone(R["_parse_app_memory"](None, VW, NOW))

    def test_other_processes_are_not_the_app(self):
        other = "\n".join([
            "  811    21:10:00  40000 com.vw.carnet.releaseca:push",
            " 9000    00:10:00  90000 com.vw.carnet.release",
            PS_LINE, "---", DALVIK, "---", PHONE])
        self.assertEqual(R["_parse_app_memory"](other, VW, NOW)["pid"], 28298)
        only_other = "  811    21:10:00  40000 com.vw.carnet.releaseca:push\n---\n---\n" + PHONE
        self.assertIsNone(R["_parse_app_memory"](only_other, VW, NOW))

    def test_an_android_without_the_rss_column(self):
        older = "  Dalvik Heap    63986    63796        0        0    81482    56906    24576"
        mem = R["_parse_app_memory"]("\n".join([PS_LINE, "---", older, "---", PHONE]), VW, NOW)
        self.assertEqual(mem["java_heap_mb"], 55.6)

    def test_an_answer_that_was_cut_short(self):
        mem = R["_parse_app_memory"](PS_LINE + "\n---\n", VW, NOW)
        self.assertEqual(mem["pid"], 28298)
        self.assertNotIn("java_heap_mb", mem)
        self.assertNotIn("phone_total_mb", mem)
        self.assertIsNone(R["_app_memory_tight"](mem))     # nothing to go by
        self.assertEqual(R["_describe_app_memory"](mem), "up 21.1 h, 605 MB")

    def test_the_line_for_the_log(self):
        mem = R["_parse_app_memory"](READING, VW, NOW)
        mem["java_heap_limit_mb"] = 512
        self.assertEqual(
            R["_describe_app_memory"](mem),
            "up 21.1 h, 605 MB, Java heap 55 of 512 MB (10%), 41 activities, "
            "phone has 4674 of 7700 MB free")
        mem["activities"] = 1
        self.assertIn(", 1 activity, ", R["_describe_app_memory"](mem))


class WhenMemoryIsTight(unittest.TestCase):
    def tight(self, **mem):
        base = {"java_heap_mb": 56.0, "java_heap_limit_mb": 512, "rss_mb": 550.0,
                "phone_total_mb": 7700, "phone_available_mb": 4600}
        base.update(mem)
        return R["_app_memory_tight"](base)

    def test_the_settings_these_tests_assume(self):
        self.assertEqual(R["APP_HEAP_QUIET_RESTART_PCT"], 50)
        self.assertEqual(R["APP_HEAP_RESTART_PCT"], 75)
        self.assertEqual(R["PHONE_MEMORY_LOW_PCT"], 10)
        self.assertEqual(R["APP_SHARE_OF_PHONE_PCT"], 15)

    def test_today_it_is_not(self):
        self.assertIsNone(self.tight())

    def test_the_heap_at_three_quarters_of_its_limit(self):
        self.assertIsNone(self.tight(java_heap_mb=383.9))
        self.assertEqual(self.tight(java_heap_mb=384.0),
                         "its Java heap is at 75% of its 512 MB limit")
        self.assertIn("at 99%", self.tight(java_heap_mb=511.0))
        self.assertEqual(self.tight(java_heap_mb=200.0, java_heap_limit_mb=256),
                         "its Java heap is at 78% of its 256 MB limit")

    def test_no_known_limit_nothing_to_compare_with(self):
        self.assertIsNone(self.tight(java_heap_mb=2000.0, java_heap_limit_mb=None))
        self.assertIsNone(R["_app_memory_filling"](
            {"java_heap_mb": 2000.0, "java_heap_limit_mb": None}))

    def test_filling_up_is_half_of_the_limit(self):
        filling = R["_app_memory_filling"]
        self.assertIsNone(filling({"java_heap_mb": 255.9, "java_heap_limit_mb": 512}))
        self.assertEqual(filling({"java_heap_mb": 256.0, "java_heap_limit_mb": 512}),
                         "its Java heap is at 50% of its 512 MB limit")
        self.assertIsNone(filling({}))

    def test_a_phone_short_of_memory_with_the_app_holding_a_good_part(self):
        self.assertEqual(
            self.tight(phone_available_mb=770, rss_mb=1155.0),
            "the phone has 10% of its memory left and the app holds 1155 MB")
        self.assertIsNone(self.tight(phone_available_mb=771, rss_mb=3000.0))
        self.assertIsNone(self.tight(phone_available_mb=100, rss_mb=1154.0))


class WhatWasTakenOut(unittest.TestCase):
    def test_the_start_script_flashes_nothing(self):
        script = ENTRYPOINT.read_text(encoding="utf-8")
        commands = [line for line in script.splitlines()
                    if not line.lstrip().startswith(("#", "echo "))]
        for word in ("fastboot flash", "set_active", "new-boot.img", "stock_boot",
                     "fastboot reboot", "fastboot boot"):
            self.assertEqual([line for line in commands if word in line], [], word)
        # It still says when a phone is in fastboot mode.
        self.assertIn("report_fastboot_device", script)
        self.assertIn("fastboot devices", script)

    def test_no_vnc_is_left(self):
        self.assertNotIn("vnc", ENTRYPOINT.read_text(encoding="utf-8").lower())
        self.assertNotIn("vnc", CONFIG.read_text(encoding="utf-8").lower())
        self.assertNotIn("vnc", SRC.read_text(encoding="utf-8").lower())
        self.assertFalse((ADDON / "rootfs/opt/vnc_input_proxy.py").exists())
        self.assertNotIn("5900", CONFIG.read_text(encoding="utf-8"))

    def test_the_pairing_cache_starts_empty(self):
        assigned = [node.value for node in ast.walk(ast.parse(SRC.read_text(encoding="utf-8")))
                    if isinstance(node, ast.Assign)
                    and isinstance(node.targets[0], ast.Attribute)
                    and node.targets[0].attr == "_cached_pairings"]
        self.assertEqual(len(assigned), 1)
        self.assertIsInstance(assigned[0], ast.Dict)
        self.assertEqual(assigned[0].keys, [])


class TheDetachARestartCauses(unittest.TestCase):
    """Stopping the app ends the Frida session.  When the relay stopped it
    on purpose that is no warning, and nobody has to be woken for it."""

    def detach(self, **state):
        method = next(n for n in ast.walk(ast.parse(SRC.read_text(encoding="utf-8")))
                      if isinstance(n, ast.FunctionDef) and n.name == "_on_detached")
        log = mock.Mock()
        ns = {"log": log}
        exec(compile(ast.Module(body=[method], type_ignores=[]), str(SRC), "exec"), ns)
        relay = types.SimpleNamespace(
            _running=True, session=object(), script=object(),
            _app_restart_running=False, _keepalive_recovering=False,
            _expect_gc_crash=False, _recovery_event=mock.Mock())
        relay.__dict__.update(state)
        ns["_on_detached"](relay, "process-terminated", None)
        return relay, log

    def test_during_a_restart_on_purpose(self):
        relay, log = self.detach(_app_restart_running=True, _keepalive_recovering=True)
        log.warning.assert_not_called()
        self.assertIn("on purpose", log.info.call_args_list[0].args[0])
        relay._recovery_event.set.assert_not_called()
        self.assertIsNone(relay.session)
        self.assertIsNone(relay.script)

    def test_at_any_other_time_it_is_a_warning_and_wakes_the_keepalive(self):
        relay, log = self.detach()
        log.warning.assert_called_once()
        relay._recovery_event.set.assert_called_once()
        self.assertIsNone(relay.session)


class TheAddOnOptions(unittest.TestCase):
    """config.yaml, read the way Home Assistant's Supervisor reads it: a
    `match(<regex>)` type is checked with re.match on the value as text."""

    def setUp(self):
        text = CONFIG.read_text(encoding="utf-8")
        options, schema = text.split("\nschema:\n")
        self.defaults = dict(re.findall(r'^  (app_restart_\w+): "?([^"\n]*)"?$', options, re.M))
        self.schema = dict(re.findall(r"^  (app_restart_\w+): '?(.*?)'?$", schema, re.M))

    def pattern(self, key):
        element = re.fullmatch(r"match\((?P<match>.*)\)\??", self.schema[key])
        self.assertIsNotNone(element, self.schema[key])
        self.assertTrue(self.schema[key].endswith("?"))      # may be left out
        return re.compile(element.group("match"))

    def test_the_defaults(self):
        self.assertEqual(self.defaults, {"app_restart_days": "sun",
                                         "app_restart_time": "03:00",
                                         "app_restart_on_low_memory": "true"})
        self.assertEqual(self.schema["app_restart_on_low_memory"], "bool?")
        self.assertTrue(self.pattern("app_restart_days").match("sun"))
        self.assertTrue(self.pattern("app_restart_time").match("03:00"))

    def test_days_home_assistant_accepts_the_relay_understands(self):
        pattern = self.pattern("app_restart_days")
        for text in ("sun", "Sun", "SUNDAY", "mon,thu", "mon, thu", "Mon Thu",
                     "tues;thurs", "daily", "off", "none", "never", "", "  sat  "):
            self.assertTrue(pattern.match(text), text)
            R["_parse_restart_days"](text)
        for text in ("sunny", "weekly", "sun 03:00", "1", "mo", "sun,", ",sun", "true"):
            self.assertFalse(pattern.match(text), text)
        words = ["mon", "monday", "tue", "tues", "tuesday", "wed", "wednesday", "thu",
                 "thur", "thurs", "thursday", "fri", "friday", "sat", "saturday",
                 "sun", "sunday"]
        chance = random.Random(3)
        for _ in range(2000):
            text = chance.choice([",", " ", ", ", ";"]).join(
                chance.choice(words) for _ in range(chance.randint(1, 4)))
            text = text.upper() if chance.random() < 0.3 else text
            self.assertTrue(pattern.match(text), text)
            self.assertGreaterEqual(len(R["_parse_restart_days"](text)), 1)

    def test_times_home_assistant_accepts_the_relay_understands(self):
        pattern = self.pattern("app_restart_time")
        for hour in range(24):
            for minute in range(60):
                for text in ("%d:%02d" % (hour, minute), "%02d:%02d" % (hour, minute)):
                    self.assertTrue(pattern.match(text), text)
                    self.assertEqual(R["_parse_restart_time"](text), (hour, minute))
        for text in ("24:00", "3", "3:5", "03:60", "3am", "03.00", ""):
            self.assertFalse(pattern.match(text), text)

    def test_the_start_script_hands_them_to_the_relay(self):
        script = ENTRYPOINT.read_text(encoding="utf-8")
        for name in ("APP_RESTART_DAYS", "APP_RESTART_TIME", "APP_RESTART_ON_LOW_MEMORY"):
            self.assertIn('export %s="${%s}"' % (name, name), script)
        # jq's // would turn an explicit false into the default
        self.assertIn(".app_restart_on_low_memory == false", script)
        source = SRC.read_text(encoding="utf-8")
        for name, default in (("APP_RESTART_DAYS", "sun"), ("APP_RESTART_TIME", "03:00"),
                              ("APP_RESTART_ON_LOW_MEMORY", "true")):
            self.assertIn('%s = os.environ.get("%s", "%s")' % (name, name, default), source)

    def test_the_relay_knows_the_command(self):
        source = SRC.read_text(encoding="utf-8")
        self.assertIn('cmd == "app_restart"', source)


if __name__ == "__main__":
    unittest.main()

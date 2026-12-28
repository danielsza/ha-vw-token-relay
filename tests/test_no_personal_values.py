"""Nothing of one person's in the repository.

The relay grew up on one phone with two cars, and for a while their VINs,
a vehicle pairing and an e-mail address were written into the code and the
notes.  These tests keep such values out: no real VIN and no real e-mail
address in any file, and the diagnostics look for the cars the app has
listed instead of two particular ones.
"""
import ast
import re
import subprocess
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parents[1]
SRC = ROOT / "vw-token-relay/rootfs/opt/vw_token_relay.py"
TREE = ast.parse(SRC.read_text(encoding="utf-8"))

VIN_SHAPE = re.compile(r"(?<![A-Za-z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Za-z0-9])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Addresses that are nobody's: the reserved example domains and the
# no-reply addresses commits are signed with.
NOBODYS = re.compile(r"@(example\.(com|org|net)|users\.noreply\.github\.com|"
                     r"noreply\.github\.com)$|^noreply@", re.I)

_VALUE = dict(zip("ABCDEFGH", range(1, 9)))
_VALUE.update(zip("JKLMN", range(1, 6)))
_VALUE.update({"P": 7, "R": 9})
_VALUE.update(zip("STUVWXYZ", range(2, 10)))
_WEIGHT = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)


def is_vin(text):
    """A VIN as cars sold in North America carry it: 17 characters with
    letters and digits, the ninth being the check digit of the rest."""
    if not VIN_SHAPE.fullmatch(text) or text.isdigit() or text.isalpha():
        return False
    total = sum((int(c) if c.isdigit() else _VALUE[c]) * w
                for c, w in zip(text, _WEIGHT))
    return text[8] == ("X" if total % 11 == 10 else str(total % 11))


def tracked_text_files():
    try:
        names = subprocess.run(["git", "-C", str(ROOT), "ls-files"], check=True,
                               capture_output=True, text=True).stdout.splitlines()
        paths = [ROOT / n for n in names]
    except (OSError, subprocess.CalledProcessError):
        paths = [p for p in ROOT.rglob("*")
                 if not any(part.startswith(".") or part in ("__pycache__", "node_modules")
                            for part in p.relative_to(ROOT).parts)]
    for path in paths:
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data[:8000]:
            continue                      # a picture
        yield path.relative_to(ROOT).as_posix(), data.decode("utf-8", "replace")


class NothingPersonalInTheFiles(unittest.TestCase):
    def test_the_check_tells_a_vin_from_other_text(self):
        # The textbook example, written in two halves so that this file
        # does not hold a VIN itself.
        example = "1M8GDM9A" + "XKP042788"
        self.assertTrue(is_vin(example))
        self.assertFalse(is_vin(example.replace("AXK", "A0K")))   # check digit changed
        self.assertFalse(is_vin("12345678901234567"))
        self.assertFalse(is_vin("ABCDEFGHJKLMNPRST"))
        self.assertFalse(is_vin(example[:-1]))                    # 16 characters

    def test_no_vin(self):
        found = sorted({(name, m.group(0)[:3] + "…")
                        for name, text in tracked_text_files()
                        for m in VIN_SHAPE.finditer(text) if is_vin(m.group(0))})
        self.assertEqual(found, [], "a real VIN is written in these files")

    def test_no_e_mail_address_of_a_person(self):
        found = sorted({(name, m.group(0).split("@")[1])
                        for name, text in tracked_text_files()
                        for m in EMAIL.finditer(text)
                        if not NOBODYS.search(m.group(0))})
        self.assertEqual(found, [], "an e-mail address is written in these files")

    def test_some_files_were_looked_at(self):
        names = [name for name, _text in tracked_text_files()]
        self.assertIn("vw-token-relay/rootfs/opt/vw_token_relay.py", names)
        self.assertIn("vw-token-relay/README.md", names)
        self.assertGreater(len(names), 15)


def _load(name, ns):
    fn = next(n for n in ast.walk(TREE)
              if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    return ns[name]


CAR_A = "1a2b3c4d-0000-0000-0000-000000000000"
CAR_B = "5e6f7a8b-0000-0000-0000-000000000000"
VIN_A, VIN_B = "WVGAAAA0000000003", "1V2BBBB0000000002"     # made up


class TheDiagnosticsLookForTheCarsTheAppListed(unittest.TestCase):
    def _relay(self, vins=None, ids=(CAR_A, CAR_B)):
        return types.SimpleNamespace(
            _lock=threading.RLock(), vehicle_ids=list(ids),
            _vehicle_vins={CAR_A: VIN_A, CAR_B: VIN_B} if vins is None else vins)

    def _words(self, relay, *extra, **how):
        return _load("_vehicle_search_words", {"re": re})(relay, *extra, **how)

    def test_the_made_up_vins_are_not_real_ones(self):
        self.assertFalse(is_vin(VIN_A))
        self.assertFalse(is_vin(VIN_B))

    def test_short_ids_vins_and_the_words_asked_for(self):
        self.assertEqual(self._words(self._relay(), "selected_vehicle"),
                         sorted(["1a2b3c4d", "5e6f7a8b", VIN_A, VIN_B, "selected_vehicle"]))

    def test_without_the_vins(self):
        self.assertEqual(self._words(self._relay(), "atlas", vins=False),
                         ["1a2b3c4d", "5e6f7a8b", "atlas"])

    def test_before_the_app_has_listed_a_car(self):
        self.assertEqual(self._words(self._relay(vins={}, ids=()), "garage_order"),
                         ["garage_order"])

    def test_nothing_that_could_end_the_quoting_reaches_the_shell(self):
        relay = self._relay(vins={CAR_A: "x' ; reboot ; '", CAR_B: "A B", "c": None, "d": ""},
                            ids=("$(id)-0000", CAR_B))
        self.assertEqual(self._words(relay, "a|b", "ok_word", "-", "-rf", "--help"),
                         ["5e6f7a8b", "ok_word"])

    def test_the_search_on_the_phone_uses_them(self):
        commands = []
        relay = self._relay()
        relay._adb_su = lambda cmd, **_k: (commands.append(cmd),
                                           types.SimpleNamespace(stdout="", stderr=""))[1]
        relay.mqttc = mock.Mock()
        words = _load("_vehicle_search_words", {"re": re})
        relay._vehicle_search_words = lambda *a, **k: words(relay, *a, **k)
        ns = {"log": mock.Mock(), "VW_PACKAGE": "com.vw.carnet.releaseca",
              "MQTT_TOPIC_PREFIX": "vw", "json": __import__("json")}
        _load("_deep_data_explore", ns)(relay)
        ns["log"].error.assert_not_called()
        greps = [c for c in commands if c.startswith("grep -rl ")]
        self.assertEqual(len(greps), 2)
        in_files, in_cache = greps
        self.assertIn("/files/", in_files)
        self.assertIn("/cache/", in_cache)
        pattern = in_files.split("'")[1]
        self.assertEqual(pattern.split("\\|"),
                         sorted(["1a2b3c4d", "5e6f7a8b", VIN_A, VIN_B, "atlas",
                                 "selected_vehicle", "garage_order"]))
        self.assertEqual(in_cache.split("'")[1].split("\\|"),
                         ["1a2b3c4d", "5e6f7a8b", "atlas", "selected_vehicle"])
        self.assertEqual(in_files.count("'"), 2)


class TheUnusedOptionIsGone(unittest.TestCase):
    def test_mqtt_topic_is_in_no_file_of_the_add_on(self):
        for name, text in tracked_text_files():
            if name.startswith("vw-token-relay/"):
                self.assertNotRegex(text, r"(?i)\bmqtt_topic\b(?!_prefix)", name)


if __name__ == "__main__":
    unittest.main()

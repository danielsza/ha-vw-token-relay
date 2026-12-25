"""The PIF fingerprint updater must not run where there is no PIF to update.

On an APatch phone the relay used to run a leftover module's fingerprint
script whenever tokens went stale.  That re-created /data/adb/pif.prop, which
re-activated the leftover module's hooks and crashed Play Store and the Play
Integrity process on every start.
"""
import ast
import json
import types
import unittest
from datetime import datetime
from pathlib import Path

OPT = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt"
SRC = OPT / "vw_token_relay.py"
SCRIPT = OPT / "update_pif.sh"
ENTRYPOINT = OPT / "entrypoint.sh"

METHODS = ("_update_pif", "_module_state", "_pif_update_applicable",
           "_warn_leftover_pif_modules", "_is_pif_active")


def _relay(root="apatch", modules=None, script_rc=0):
    """Build a stub relay.  modules: {id: set of files present in its dir}."""
    modules = modules or {}
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    fns = [n for n in ast.walk(tree)
           if isinstance(n, ast.FunctionDef) and n.name in METHODS]
    assert {f.name for f in fns} == set(METHODS)
    runs = []

    def run(args, **kw):
        runs.append(args)
        if args[:2] == ["sh", "/opt/update_pif.sh"]:
            return types.SimpleNamespace(returncode=script_rc, stdout="PIF: ran\n", stderr="")
        if args[0] == "adb" and "ls" in args[-1]:
            listed = []
            for path in args[-1].split()[1:]:
                if not path.startswith("/data/adb/modules/"):
                    continue
                mod, _, name = path[len("/data/adb/modules/"):].partition("/")
                if name in modules.get(mod, ()):
                    listed.append(path)
            return types.SimpleNamespace(returncode=0, stdout="\n".join(listed), stderr="")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    warnings = []
    ns = {"subprocess": types.SimpleNamespace(run=run, TimeoutExpired=TimeoutError),
          "json": json, "datetime": datetime,
          "time": types.SimpleNamespace(sleep=lambda s: None),
          "MQTT_TOPIC_PREFIX": "vw",
          "log": types.SimpleNamespace(info=lambda *a: None, debug=lambda *a: None,
                                       error=lambda *a: None,
                                       warning=lambda *a: warnings.append(a))}
    exec(compile(ast.Module(body=fns, type_ignores=[]), str(SRC), "exec"), ns)
    published = []
    relay = types.SimpleNamespace(
        _PIF_MODULE_IDS=("playintegrityfix", "playintegrityfork", "tricky_store"),
        _detect_root_method=lambda: root,
        _run_prop_unify=lambda persist=True: None,
        mqttc=types.SimpleNamespace(
            publish=lambda topic, payload=None, **kw: published.append((topic, payload))))
    for name in METHODS:
        setattr(relay, name, types.MethodType(ns[name], relay))
    return relay, runs, published, warnings


def _script_runs(runs):
    return [r for r in runs if r[:2] == ["sh", "/opt/update_pif.sh"]]


ENABLED = {"module.prop"}
DISABLED = {"module.prop", "disable"}


class ModuleStateTests(unittest.TestCase):
    def test_states(self):
        relay, *_ = _relay(modules={"playintegrityfix": ENABLED,
                                    "playintegrityfork": DISABLED,
                                    "tricky_store": {"module.prop", "remove"}})
        self.assertEqual(relay._module_state("playintegrityfix"), "enabled")
        self.assertEqual(relay._module_state("playintegrityfork"), "disabled")
        self.assertEqual(relay._module_state("tricky_store"), "disabled")
        self.assertEqual(relay._module_state("zygisksu"), "absent")


class UpdateGateTests(unittest.TestCase):
    def test_apatch_never_runs_the_updater_even_with_a_leftover_module(self):
        relay, runs, published, warnings = _relay(
            root="apatch", modules={"playintegrityfix": ENABLED})
        self.assertFalse(relay._update_pif())
        self.assertEqual(_script_runs(runs), [])
        self.assertEqual(json.loads(published[-1][1])["status"], "skipped")
        # ...and it says so loudly, because that module should not be there.
        self.assertTrue(any("LEFTOVER MODULE" in w[0] for w in warnings))

    def test_apatch_without_modules_is_quiet(self):
        relay, runs, _, warnings = _relay(root="apatch")
        self.assertFalse(relay._update_pif())
        self.assertEqual(_script_runs(runs), [])
        self.assertEqual(warnings, [])

    def test_disabled_module_is_not_updated(self):
        relay, runs, _, _ = _relay(root="magisk", modules={"playintegrityfix": DISABLED})
        self.assertFalse(relay._update_pif())
        self.assertEqual(_script_runs(runs), [])

    def test_enabled_module_on_magisk_is_updated(self):
        for mod in ("playintegrityfix", "playintegrityfork", "tricky_store"):
            relay, runs, published, _ = _relay(root="magisk", modules={mod: ENABLED})
            self.assertTrue(relay._update_pif())
            self.assertEqual(_script_runs(runs), [["sh", "/opt/update_pif.sh", "--reboot"]])
            self.assertEqual(json.loads(published[-1][1])["status"], "success")

    def test_force_overrides_the_gate(self):
        relay, runs, _, _ = _relay(root="apatch")
        self.assertTrue(relay._update_pif(force=True))
        self.assertEqual(_script_runs(runs),
                         [["sh", "/opt/update_pif.sh", "--reboot", "--force"]])

    def test_script_reporting_nothing_to_update_counts_as_skipped(self):
        relay, _, published, _ = _relay(root="magisk",
                                        modules={"playintegrityfix": ENABLED}, script_rc=3)
        self.assertFalse(relay._update_pif())
        self.assertEqual(json.loads(published[-1][1])["status"], "skipped")

    def test_leftover_warning_is_rate_limited(self):
        relay, _, _, warnings = _relay(root="apatch", modules={"playintegrityfix": ENABLED})
        relay._update_pif()
        relay._update_pif()
        self.assertEqual(sum("LEFTOVER MODULE" in w[0] for w in warnings), 1)


class PifActiveTests(unittest.TestCase):
    def test_disabled_module_is_not_active(self):
        relay, *_ = _relay(root="magisk", modules={"playintegrityfix": DISABLED})
        self.assertFalse(relay._is_pif_active())

    def test_enabled_module_is_active_on_magisk_only(self):
        relay, *_ = _relay(root="magisk", modules={"playintegrityfix": ENABLED})
        self.assertTrue(relay._is_pif_active())
        relay, *_ = _relay(root="apatch", modules={"playintegrityfix": ENABLED})
        self.assertFalse(relay._is_pif_active())


class ScriptTests(unittest.TestCase):
    def test_apatch_guard_comes_before_any_module_is_touched(self):
        text = SCRIPT.read_text(encoding="utf-8")
        guard = text.index("test -d /data/adb/ap'")
        self.assertLess(guard, text.index("autopif4.sh"))
        self.assertLess(guard, text.index("AUTOPIF_SCRIPT="))
        self.assertIn("exit 3", text[guard:guard + 300])

    def test_every_module_is_checked_for_the_disable_marker(self):
        text = SCRIPT.read_text(encoding="utf-8")
        for mod in ("tricky_store", "playintegrityfix", "playintegrityfork"):
            self.assertIn(f"module_enabled /data/adb/modules/{mod}", text)
        self.assertNotIn("su -c 'test -d /data/adb/modules/playintegrityf", text)

    def test_entrypoint_never_installs_pif_on_apatch(self):
        text = ENTRYPOINT.read_text(encoding="utf-8")
        body = text[text.index("ensure_pif_installed() {"):]
        self.assertLess(body.index("test -d /data/adb/ap'"),
                        body.index("installing PlayIntegrityFork"))


if __name__ == "__main__":
    unittest.main()

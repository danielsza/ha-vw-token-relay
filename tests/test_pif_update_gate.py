"""The PIF fingerprint updater must not run where there is no PIF to update.

On an APatch phone the relay used to run a leftover module's fingerprint
script whenever tokens went stale.  That re-created /data/adb/pif.prop, which
re-activated the leftover module's hooks and crashed Play Store and the Play
Integrity process on every start.
"""
import ast
import contextlib
import json
import shlex
import shutil
import subprocess
import types
import unittest
from datetime import datetime
from pathlib import Path

OPT = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt"
SRC = OPT / "vw_token_relay.py"
SCRIPT = OPT / "update_pif.sh"
ENTRYPOINT = OPT / "entrypoint.sh"

METHODS = ("_update_pif", "_module_state", "_has_enabled_zygisk",
           "_pif_update_applicable", "_warn_leftover_pif_modules",
           "_is_pif_active", "_populate_device_headers")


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
          "VW_PACKAGE": "com.vw.carnet.release",
          "log": types.SimpleNamespace(info=lambda *a: None, debug=lambda *a: None,
                                       error=lambda *a: None,
                                       warning=lambda *a: warnings.append(a))}
    exec(compile(ast.Module(body=fns, type_ignores=[]), str(SRC), "exec"), ns)
    published = []
    relay = types.SimpleNamespace(
        _PIF_MODULE_IDS=("playintegrityfix", "playintegrityfork", "tricky_store"),
        _ZYGISK_MODULE_IDS=("rezygisk", "zygisksu", "neozygisk"),
        _detect_root_method=lambda: root,
        _run_prop_unify=lambda persist=True: None,
        _adb_check=lambda: True,
        _app_headers={},
        _frida_header_keys=set(),
        _lock=contextlib.nullcontext(),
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

    def test_apatch_with_rezygisk_and_alwaysstrong_runs_updater(self):
        relay, runs, published, warnings = _relay(
            root="apatch", modules={"rezygisk": ENABLED, "tricky_store": ENABLED})
        self.assertTrue(relay._update_pif())
        self.assertEqual(_script_runs(runs), [["sh", "/opt/update_pif.sh", "--reboot"]])
        self.assertEqual(json.loads(published[-1][1])["status"], "success")
        self.assertEqual(warnings, [])

    def test_apatch_with_disabled_rezygisk_still_blocks_leftover_pif(self):
        relay, runs, published, warnings = _relay(
            root="apatch", modules={"rezygisk": DISABLED, "playintegrityfix": ENABLED})
        self.assertFalse(relay._update_pif())
        self.assertEqual(_script_runs(runs), [])
        self.assertEqual(json.loads(published[-1][1])["status"], "skipped")
        self.assertTrue(any("LEFTOVER MODULE" in w[0] for w in warnings))


class PifActiveTests(unittest.TestCase):
    def test_disabled_module_is_not_active(self):
        relay, *_ = _relay(root="magisk", modules={"playintegrityfix": DISABLED})
        self.assertFalse(relay._is_pif_active())

    def test_enabled_module_is_active_on_magisk_only(self):
        relay, *_ = _relay(root="magisk", modules={"playintegrityfix": ENABLED})
        self.assertTrue(relay._is_pif_active())
        relay, *_ = _relay(root="apatch", modules={"playintegrityfix": ENABLED})
        self.assertFalse(relay._is_pif_active())

    def test_apatch_with_zygisk_and_alwaysstrong_is_active(self):
        for zygisk in ("rezygisk", "zygisksu", "neozygisk"):
            relay, *_ = _relay(root="apatch",
                               modules={zygisk: ENABLED, "tricky_store": ENABLED})
            self.assertTrue(relay._is_pif_active(), zygisk)

    def test_apatch_with_zygisk_but_no_pif_is_not_active(self):
        relay, *_ = _relay(root="apatch", modules={"rezygisk": ENABLED})
        self.assertFalse(relay._is_pif_active())


class DeviceHeadersRefreshTests(unittest.TestCase):
    def test_overwrite_seeded_refreshes_adb_model_but_not_live_frida_headers(self):
        tree = ast.parse(SRC.read_text(encoding="utf-8"))
        fn = next(n for n in ast.walk(tree)
                  if isinstance(n, ast.FunctionDef) and n.name == "_populate_device_headers")
        model = ["Pixel 4 XL"]

        def fake_run(args, **kw):
            if "dumpsys" in args:
                return types.SimpleNamespace(returncode=0, stdout="versionName=2026.12.9-10111\n")
            if "ro.product.model" in args:
                return types.SimpleNamespace(returncode=0, stdout=model[0] + "\n")
            if "ro.build.version.sdk" in args:
                return types.SimpleNamespace(returncode=0, stdout="33\n")
            return types.SimpleNamespace(returncode=0, stdout="")

        ns = {"subprocess": types.SimpleNamespace(run=fake_run),
              "json": json, "VW_PACKAGE": "com.vw.carnet.release",
              "MQTT_TOPIC_PREFIX": "vw",
              "log": types.SimpleNamespace(info=lambda *a: None, warning=lambda *a: None)}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
        published = []
        relay = types.SimpleNamespace(
            _adb_check=lambda: True,
            _app_headers={},
            _frida_header_keys=set(),
            _lock=contextlib.nullcontext(),
            mqttc=types.SimpleNamespace(
                publish=lambda topic, payload=None, **kw: published.append((topic, payload))))
        populate = types.MethodType(ns["_populate_device_headers"], relay)

        populate()
        self.assertEqual(relay._app_headers["x-app-device-model"], "Pixel 4 XL")

        # Frida captured other headers (e.g. User-Agent) but NOT x-app-device-model:
        # overwrite_seeded must still refresh x-app-device-model after prop_unify.
        relay._app_headers["User-Agent"] = "okhttp/5.5.1"
        relay._frida_header_keys.add("User-Agent")
        model[0] = "Pixel 6a"
        populate(overwrite_seeded=True)
        self.assertEqual(relay._app_headers["x-app-device-model"], "Pixel 6a")

        # Once Frida has captured x-app-device-model directly, ADB must not clobber it
        relay._frida_header_keys.add("x-app-device-model")
        model[0] = "Pixel 4 XL"
        populate(overwrite_seeded=True)
        self.assertEqual(relay._app_headers["x-app-device-model"], "Pixel 6a")


class ScriptTests(unittest.TestCase):
    def test_apatch_guard_comes_before_any_module_is_touched(self):
        text = SCRIPT.read_text(encoding="utf-8")
        guard = text.index("test -d /data/adb/ap'")
        self.assertLess(guard, text.index("autopif4.sh"))
        self.assertLess(guard, text.index("AUTOPIF_SCRIPT="))
        self.assertIn("exit 3", text[guard:guard + 300])
        self.assertIn("! zygisk_enabled", text[guard:guard + 120])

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

    def test_agent_hooks_all_ssl_modules_and_watches_dlopen(self):
        agent_path = SRC.parents[2] / "frida-agent/agent.js"
        agent = agent_path.read_text(encoding="utf-8")
        agent_code = "\n".join(
            line for line in agent.splitlines()
            if not line.lstrip().startswith("//")
        )
        # Multi-module SSL + .data.rel.ro Conscrypt JNI table scan
        self.assertIn("function scanAndHookSslModules", agent_code)
        self.assertIn("function hookConscryptFromNativeTable", agent_code)
        self.assertIn("SSL_MODULES (5s):", agent_code)
        self.assertIn("ENGINE_SSL_write_direct", agent_code)
        self.assertIn("setApplicationProtocols", agent_code)
        # MediaTek / Android 15 safety invariants:
        # 1. Never hook libdl.so's dlopen / android_dlopen_ext
        self.assertIn("__loader_android_dlopen_ext", agent_code)
        self.assertNotIn("findAllNativeExports('dlopen')", agent_code)
        self.assertNotIn("findNativeExport('dlopen')", agent_code)
        self.assertNotIn("findAllNativeExports('android_dlopen_ext')", agent_code)
        self.assertNotIn("findNativeExport('android_dlopen_ext')", agent_code)
        # 2. Never patch libart.so!RegisterNatives and never call .detach()
        self.assertNotIn("registerNativesPtr", agent_code)
        self.assertNotIn("RegisterNatives", agent_code)
        self.assertNotIn(".detach()", agent_code)
        # 3. Skip linker64 patching on already-running processes (FRIDA_RUNNING)
        self.assertIn("RenderThread|mqt_js", agent_code)
        # 4. Bounded readable-range reads (avoid PROT_NONE ELF gaps) + cached zlib
        self.assertIn("function findReadableRange", agent_code)
        self.assertIn("function readBoundedCString", agent_code)
        self.assertIn("function ensureZlibFns", agent_code)
        self.assertIn("Interceptor.beginTransaction", agent_code)
        # 5. Skip Chromium / Cronet / WebView in ALPN, SSL_write, and SSL_read
        self.assertIn("_SKIP_SSL_MOD_RE", agent_code)
        self.assertIn("cronet|tethering|webview|monochrome|trichrome|chromium", agent_code)
        # 6. Static ALPN buffer + JNI exception guards
        self.assertIn("_H11_ALPN_BUF", agent_code)
        self.assertIn("ExceptionCheck", agent_code)
        self.assertIn("ExceptionClear", agent_code)
        # 5. Syntax-check agent.js with node when available
        if shutil.which("node"):
            r = subprocess.run(["node", "--check", str(agent_path)],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_check_prop_mismatch_parses_json_pif_config(self):
        tree = ast.parse(SRC.read_text(encoding="utf-8"))
        fn = next(n for n in ast.walk(tree)
                  if isinstance(n, ast.FunctionDef) and n.name == "_check_prop_mismatch")
        pif_json = json.dumps({
            "FINGERPRINT": "google/bluejay/bluejay:13/TQ3A.230901.001/10750268:user/release-keys",
            "MODEL": "Pixel 6a",
            "DEVICE": "bluejay",
            "BRAND": "google",
            "MANUFACTURER": "Google",
            "PRODUCT": "bluejay",
        })

        def fake_run(args, **kw):
            # Must pass a single quoted su -c '...' arg to adb shell
            self.assertEqual(args[:2], ["adb", "shell"])
            self.assertEqual(len(args), 3)
            self.assertTrue(args[2].startswith("su -c '"), args[2])
            cmd = args[2]
            if "/data/adb/tricky_store/custom.pif.json" in cmd:
                return types.SimpleNamespace(returncode=0, stdout=pif_json, stderr="")
            if "ro.product.model" in cmd:
                return types.SimpleNamespace(returncode=0, stdout="Pixel 4 XL\n", stderr="")
            if "ro.build.fingerprint" in cmd:
                return types.SimpleNamespace(
                    returncode=0,
                    stdout="google/coral/coral:13/TP1A.221005.002.B2/9382335:user/release-keys\n",
                    stderr="",
                )
            return types.SimpleNamespace(returncode=1, stdout="", stderr="")

        ns = {"subprocess": types.SimpleNamespace(run=fake_run),
              "json": json, "shlex": shlex,
              "log": types.SimpleNamespace(info=lambda *a: None, debug=lambda *a: None,
                                           warning=lambda *a: None, error=lambda *a: None)}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
        relay = types.SimpleNamespace(_is_pif_active=lambda: True)
        res = types.MethodType(ns["_check_prop_mismatch"], relay)()
        self.assertTrue(res["has_mismatch"])
        self.assertEqual(res["pif_model"], "Pixel 6a")
        self.assertEqual(res["real_model"], "Pixel 4 XL")


if __name__ == "__main__":
    unittest.main()

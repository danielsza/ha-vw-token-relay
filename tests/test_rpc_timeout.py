"""A hung app must not block the keepalive thread."""
import ast
import threading
import types
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
TREE = ast.parse(SRC.read_text(encoding="utf-8"))


def _load(name):
    fn = next(n for n in ast.walk(TREE)
              if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {"threading": threading,
          "log": types.SimpleNamespace(debug=lambda *a: None, warning=lambda *a: None)}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    return ns[name]


def _relay(**exports):
    return types.SimpleNamespace(
        script=types.SimpleNamespace(exports_sync=types.SimpleNamespace(**exports)))


class RpcTimeoutTests(unittest.TestCase):
    def setUp(self):
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        self.rpc = _load("_rpc")

    def test_returns_the_answer(self):
        relay = _relay(echo=lambda value: value)
        self.assertEqual(self.rpc(relay, "echo", "hi"), "hi")

    def test_passes_errors_through(self):
        def boom():
            raise ValueError("script is destroyed")
        with self.assertRaises(ValueError):
            self.rpc(_relay(boom=boom), "boom")

    def test_hung_call_times_out(self):
        relay = _relay(getStats=self.release.wait)
        with self.assertRaises(TimeoutError):
            self.rpc(relay, "getStats", timeout=0.05)

    def test_hung_stats_call_reads_as_unresponsive(self):
        relay = _relay(getStats=self.release.wait)
        relay._rpc = lambda name: self.rpc(relay, name, timeout=0.05)
        self.assertIsNone(_load("_frida_hooks_have_ssl_activity")(relay))

    def test_no_direct_rpc_calls_left_on_the_recovery_path(self):
        src = SRC.read_text(encoding="utf-8")
        wanted = {"_rehook_frida", "_frida_hooks_have_ssl_activity"}
        bodies = [ast.get_source_segment(src, n) for n in ast.walk(TREE)
                  if isinstance(n, ast.FunctionDef) and n.name in wanted]
        self.assertEqual(len(bodies), len(wanted))
        for body in bodies:
            self.assertNotIn("exports_sync", body)


class PreferencesScanTests(unittest.TestCase):
    """The agent has not been able to read the app's preferences since
    v1.59.4 (its readSharedPrefs only returns an error), so the relay's
    scan of them for tokens could only log a warning: one at every start,
    "SHAREDPREFS: listing error: Java bridge disabled in agent v3.3"."""

    def _source_of(self, name):
        src = SRC.read_text(encoding="utf-8")
        return next(ast.get_source_segment(src, n) for n in ast.walk(TREE)
                    if isinstance(n, ast.FunctionDef) and n.name == name)

    def test_the_scan_is_gone(self):
        names = {n.name for n in ast.walk(TREE) if isinstance(n, ast.FunctionDef)}
        self.assertNotIn("_scan_shared_prefs_for_tokens", names)
        self.assertNotIn("SHAREDPREFS:", SRC.read_text(encoding="utf-8"))

    def test_nothing_asks_for_it_after_attaching_or_while_recovering(self):
        for name in ("_attach_frida", "_keepalive_loop"):
            body = self._source_of(name)
            self.assertNotIn("shared_prefs", body, name)
            self.assertNotIn("SharedPreferences", body, name)

    def test_the_agent_still_answers_with_an_error(self):
        # If the agent ever reads preferences again, this test is the
        # reminder that the relay stopped asking.
        agent = (SRC.parents[2] / "frida-agent/agent.js").read_text(encoding="utf-8")
        self.assertIn("readSharedPrefs: function (prefName) { return _JAVA_STUB_ERROR; }", agent)


if __name__ == "__main__":
    unittest.main()

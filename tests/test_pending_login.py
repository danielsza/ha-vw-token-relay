"""A pending login screen must block app restarts until auto-login runs."""
import ast
import threading
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"


def _relay(login_age_s, expiry_offset_min, fresh_after_login=False):
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "_handle_pending_login")
    ns = {"datetime": datetime,
          "log": types.SimpleNamespace(info=lambda *a: None, warning=lambda *a: None,
                                       error=lambda *a: None),
          "time": types.SimpleNamespace(sleep=lambda s: None)}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    calls = []
    relay = types.SimpleNamespace(
        _login_flow_active=datetime.now() - timedelta(seconds=login_age_s),
        _maintenance=threading.Event(), _lock=threading.Lock(), tokens={},
        global_expiry=datetime.now() + timedelta(minutes=expiry_offset_min),
        _auto_login=lambda: calls.append("login"),
        _tokens_are_fresh=lambda: fresh_after_login,
        _consecutive_login_failures=2,
        _consecutive_api_failures=0,
        _recovery_attempts_since_success=0,
        _auto_paused=False,
        _check_auto_pause=lambda: None)
    return ns["_handle_pending_login"], relay, calls


class PendingLoginTests(unittest.TestCase):
    def test_recent_login_screen_blocks_restart(self):
        handle, relay, calls = _relay(60, -3000)
        self.assertTrue(handle(relay))
        self.assertEqual(calls, [])

    def test_stale_login_screen_runs_auto_login(self):
        handle, relay, calls = _relay(200, -3000)
        self.assertTrue(handle(relay))
        self.assertEqual(calls, ["login"])
        self.assertIsNone(relay._login_flow_active)

    def test_failed_auto_login_is_counted(self):
        handle, relay, _ = _relay(200, -3000)
        handle(relay)
        self.assertEqual(relay._consecutive_login_failures, 3)

    def test_successful_auto_login_clears_the_counter(self):
        handle, relay, _ = _relay(200, -3000, fresh_after_login=True)
        handle(relay)
        self.assertEqual(relay._consecutive_login_failures, 0)

    def test_valid_token_clears_the_flag(self):
        handle, relay, calls = _relay(200, 25)
        self.assertFalse(handle(relay))
        self.assertEqual(calls, [])
        self.assertIsNone(relay._login_flow_active)


if __name__ == "__main__":
    unittest.main()

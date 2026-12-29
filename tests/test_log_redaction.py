"""Passwords must never reach the log."""
import ast
import logging
import subprocess
import sys
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
TREE = ast.parse(SRC.read_text(encoding="utf-8"))
SECRET = "Ex@mple &pass1"


def _load(*names, **ns):
    body = [n for n in ast.walk(TREE)
            if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names]
    exec(compile(ast.Module(body=body, type_ignores=[]), str(SRC), "exec"), ns)
    return ns


class FormatterTests(unittest.TestCase):
    def setUp(self):
        self.ns = _load("RedactingFormatter", "adb_escape", logging=logging)
        self.fmt = self.ns["RedactingFormatter"]("%(message)s",
                                                 secrets=[SECRET, None, "1234"])

    def _line(self, msg, *args, exc_info=None):
        return self.fmt.format(logging.LogRecord(
            "t", logging.INFO, "f", 1, msg, args, exc_info))

    def test_plain_password(self):
        self.assertEqual(self._line("text='%s'", SECRET), "text='[redacted]'")

    def test_failed_adb_command(self):
        cmd = ["adb", "shell", "input text " + self.ns["adb_escape"](SECRET)]
        line = self._line("failed: %s", subprocess.TimeoutExpired(cmd, 10))
        self.assertIn("[redacted]", line)
        self.assertNotIn("pass1", line)

    def test_traceback(self):
        try:
            raise ValueError(SECRET)
        except ValueError:
            line = self._line("boom", exc_info=sys.exc_info())
        self.assertNotIn(SECRET, line)

    def test_short_values_leave_the_line_alone(self):
        self.assertEqual(self._line("tap(1234, 5)"), "tap(1234, 5)")


class UiDumpTests(unittest.TestCase):
    def test_typed_text_is_masked(self):
        lines = []
        log = logging.Logger("t")
        log.info = lambda fmt, *a: lines.append(fmt % a)
        dump = _load("_log_ui_elements", log=log)["_log_ui_elements"]
        dump('<h><node class="android.widget.EditText" text="hunter2" '
             'resource-id="password"/>'
             '<node class="android.widget.Button" text="Next"/></h>', "x")
        self.assertIn("text='<7 chars>'", lines[0])
        self.assertIn("text='Next'", lines[1])


class WiringTests(unittest.TestCase):
    def test_main_redacts_before_the_relay_starts(self):
        main = next(n for n in TREE.body
                    if isinstance(n, ast.FunctionDef) and n.name == "main")
        src = ast.unparse(main)
        self.assertIn("redact_log(args.vw_password, args.google_password, "
                      "args.mqtt_pass)", src)
        self.assertLess(src.index("redact_log("), src.index("VWTokenRelay("))


if __name__ == "__main__":
    unittest.main()

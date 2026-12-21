"""The ADB key must be written by root, on its own line."""
import ast
import types
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"


def _run_persist():
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "_persist_adb_key_on_phone")
    calls = []

    def run(args, **kw):
        calls.append(args)
        return types.SimpleNamespace(returncode=0, stderr="")

    ns = {"os": types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
          "subprocess": types.SimpleNamespace(run=run),
          "log": types.SimpleNamespace(info=lambda *a: None, warning=lambda *a: None)}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    ns[fn.name](None)
    return calls[-1]


class AdbKeyTests(unittest.TestCase):
    def test_whole_command_is_quoted_for_su(self):
        args = _run_persist()
        self.assertEqual(args[:2], ["adb", "shell"])
        self.assertEqual(len(args), 3)
        self.assertTrue(args[2].startswith("su -c '"))
        self.assertTrue(args[2].endswith("'"))
        self.assertEqual(args[2].count("'"), 2)

    def test_key_is_kept_on_its_own_line(self):
        self.assertIn("{ echo; cat /data/local/tmp/adbkey.pub; echo; } >>",
                      _run_persist()[2])


if __name__ == "__main__":
    unittest.main()

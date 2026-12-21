"""The no-nav diagnostic and the startup banner version."""
import ast
import logging
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
TEXT = SRC.read_text(encoding="utf-8")
TREE = ast.parse(TEXT)

VW_PKG = "com.vw.carnet.releaseca"

XML = """<hierarchy>
<node package="{pkg}" text="" content-desc="" bounds="[0,0][1,1]"/>
<node package="{pkg}" text="Atlas" content-desc="" resource-id="a:id/name"
      clickable="true" bounds="[10,20][30,40]"/>
<node package="{pkg}" text="" content-desc="Menu" clickable="false"
      bounds="[1,2][3,4]"/>
</hierarchy>""".format(pkg=VW_PKG)


class UiSummaryTests(unittest.TestCase):
    def _fn(self, log):
        fn = next(n for n in ast.walk(TREE)
                  if isinstance(n, ast.FunctionDef) and n.name == "_log_ui_summary")
        ns = {"log": log, "VW_PACKAGE": VW_PKG}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
        return ns["_log_ui_summary"]

    def _run(self, xml, **kw):
        lines = []
        log = logging.getLogger("t")
        log.info = lambda fmt, *a: lines.append(fmt % a)
        self._fn(log)(None, xml, "x", **kw)
        return lines

    def test_one_line_with_vw_labels_only(self):
        xml = XML.replace("</hierarchy>",
                          '<node package="com.other.app" text="Other app"/></hierarchy>')
        lines = self._run(xml)
        self.assertEqual(lines, ["UI_SUMMARY[x]: Atlas | Menu"])

    def test_limit_and_bad_xml(self):
        self.assertEqual(self._run(XML, limit=1),
                         ["UI_SUMMARY[x]: Atlas | (+1 more)"])
        self.assertEqual(self._run("<not xml"), [])   # must not raise

    def test_banner_uses_build_version(self):
        self.assertNotIn("v1.53.18 running", TEXT)
        self.assertIn('RELAY_VERSION = os.environ.get("RELAY_VERSION")', TEXT)
        self.assertIn("ENV RELAY_VERSION=${BUILD_VERSION}",
                      (SRC.parents[2] / "Dockerfile").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

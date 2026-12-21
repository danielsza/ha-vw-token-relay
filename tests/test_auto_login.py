"""Tests for the OIDC auto-login (email -> Next -> password -> submit).

Runs without a phone: frida/paho are stubbed and adb is replaced by a small
simulated phone whose soft keyboard collapses anything below its top edge
(y=1371) to zero height — exactly what uiautomator reported for the "Next"
button in the failing runs:

    tap_element(540,1371) Next button [[335,1371][745,1371]] text='Next'

Run:  python -m unittest discover -s tests -v
"""
import os
import sys
import types
import unittest
from datetime import datetime, timedelta
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "vw-token-relay", "rootfs", "opt"))
sys.modules.setdefault("frida", types.ModuleType("frida"))
_paho = types.ModuleType("paho")
_paho_mqtt = types.ModuleType("paho.mqtt")
_paho_client = types.ModuleType("paho.mqtt.client")
_paho.mqtt = _paho_mqtt
_paho_mqtt.client = _paho_client
sys.modules.setdefault("paho", _paho)
sys.modules.setdefault("paho.mqtt", _paho_mqtt)
sys.modules.setdefault("paho.mqtt.client", _paho_client)

import vw_token_relay as vtr  # noqa: E402

PKG = vtr.VW_PACKAGE
EMAIL = "driver@example.com"
PASSWORD = "Secr3t-pass"


def _pb(s):
    """Bounds parser for the fake phone (independent of the code under test)."""
    import re
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", s)
    return tuple(int(g) for g in m.groups())


def _node(cls, bounds, text="", rid="", password=False, clickable=True):
    return {"class": cls, "bounds": bounds, "text": text,
            "resource-id": rid, "password": "true" if password else "false",
            "clickable": "true" if clickable else "false",
            "content-desc": "", "package": PKG}


def _xml(nodes):
    def esc(v):
        return (v.replace("&", "&amp;").replace('"', "&quot;")
                 .replace("<", "&lt;"))
    body = "".join(
        "<node " + " ".join(f'{k}="{esc(v)}"' for k, v in n.items()) + " />"
        for n in nodes)
    return ('<?xml version="1.0" encoding="UTF-8"?><hierarchy rotation="0">'
            f'<node class="android.widget.FrameLayout" package="{PKG}" '
            f'bounds="[0,0][1080,2400]">{body}</node></hierarchy>')


# ── Pure helpers ───────────────────────────────────────────────────
class HelperTests(unittest.TestCase):
    def test_zero_height_next_from_log_is_not_tappable(self):
        self.assertFalse(vtr.bounds_tappable("[335,1371][745,1371]"))

    def test_real_next_from_log_is_tappable(self):
        self.assertTrue(vtr.bounds_tappable("[335,748][745,877]"))

    def test_garbage_bounds(self):
        self.assertFalse(vtr.bounds_tappable(""))
        self.assertFalse(vtr.bounds_tappable("nope"))
        self.assertIsNone(vtr.parse_bounds(None))

    def test_ime_shown(self):
        self.assertTrue(vtr.ime_shown("  mInputShown=true mShowRequested=true"))
        self.assertTrue(vtr.ime_shown("mIsInputViewShown=true"))
        self.assertFalse(vtr.ime_shown("mInputShown=false"))
        self.assertIsNone(vtr.ime_shown(""))

    def test_ime_shown_ignores_history_below_live_state(self):
        out = ("InputMethodManagerService:\n  mInputShown=false\n"
               "  SoftInputShowHide history:\n    mInputShown=true\n")
        self.assertFalse(vtr.ime_shown(out))

    def test_password_finder_rejects_email_field(self):
        # The 06:46:34 dump: still the email page, field holds the email.
        xml = _xml([_node("android.widget.EditText", "[88,1007][992,1117]",
                          text=EMAIL, rid="input_email")])
        self.assertIsNone(vtr.find_password_field(xml, EMAIL))

    def test_password_finder_ignores_anonymous_field_while_email_visible(self):
        xml = _xml([
            _node("android.widget.EditText", "[88,1007][992,1117]", text=EMAIL),
            _node("android.widget.EditText", "[88,1200][992,1300]"),
        ])
        self.assertIsNone(vtr.find_password_field(xml, EMAIL))

    def test_password_finder_prefers_password_flag(self):
        xml = _xml([
            _node("android.widget.EditText", "[88,800][992,900]"),
            _node("android.widget.EditText", "[88,1029][904,1139]", password=True),
        ])
        cx, cy, bounds, _ = vtr.find_password_field(xml, EMAIL)
        self.assertEqual(bounds, "[88,1029][904,1139]")

    def test_password_finder_accepts_empty_field_on_password_page(self):
        # The 06:55:59 success dump: one empty EditText, no input_password id.
        xml = _xml([_node("android.widget.EditText", "[88,1029][904,1139]")])
        self.assertEqual(vtr.find_password_field(xml, EMAIL)[:2], (496, 1084))

    def test_password_finder_skips_zero_area(self):
        xml = _xml([_node("android.widget.EditText", "[88,1371][904,1371]",
                          password=True)])
        self.assertIsNone(vtr.find_password_field(xml, EMAIL))


# ── Simulated phone ────────────────────────────────────────────────
class FakePhone:
    KB_TOP = 1371

    def __init__(self, relay, ime_reporting=True, email_advances=True,
                 prefill=""):
        self.relay = relay
        self.ime_reporting = ime_reporting
        self.email_advances = email_advances
        self.screen = "native_login"
        self.keyboard = False
        self.focus = None
        self.fields = {"email": prefill, "password": ""}
        self.left_webview = False   # BACK pressed with no keyboard
        self.clock = 0.0

    # layout -----------------------------------------------------------
    def _layout(self):
        if self.screen == "native_login":
            return [_node("android.widget.Button", "[110,1345][970,1477]",
                          text="Log in", rid=f"{PKG}:id/loginButton")]
        if self.screen == "email":
            return [
                _node("android.widget.EditText", "[88,1221][992,1331]",
                      text=self.fields["email"], rid="input_email"),
                _node("android.widget.Button", "[335,1400][745,1530]",
                      text="Next", rid="next-btn"),
            ]
        if self.screen == "password":
            return [
                _node("android.widget.EditText", "[88,1029][904,1139]",
                      password=True),
                _node("android.widget.Button", "[583,1438][992,1481]",
                      text="Next", rid="next-btn"),
            ]
        return [_node("android.widget.TextView", "[0,200][1080,300]",
                      text="Home", clickable=False)]

    def _visible(self):
        out = []
        for n in self._layout():
            x1, y1, x2, y2 = _pb(n["bounds"])
            if self.keyboard and y1 >= self.KB_TOP:
                n = dict(n, bounds=f"[{x1},{self.KB_TOP}][{x2},{self.KB_TOP}]")
            out.append(n)
        return out

    def dump(self):
        return _xml(self._visible())

    # input ------------------------------------------------------------
    def _tap(self, x, y):
        if self.keyboard and y >= self.KB_TOP:
            return  # landed on the keyboard
        for n in self._visible():
            b = _pb(n["bounds"])
            if not (b[0] <= x < b[2] and b[1] <= y < b[3]):
                continue
            if "EditText" in n["class"]:
                self.focus = "email" if self.screen == "email" else "password"
                self.keyboard = True
            elif "loginButton" in n["resource-id"]:
                self.screen = "email"
            elif n["text"] == "Next":
                self._submit()
            return

    def _submit(self):
        if self.screen == "email" and self.email_advances:
            self.screen, self.focus, self.keyboard = "password", None, False
        elif self.screen == "password":
            self.screen, self.focus, self.keyboard = "home", None, False
            self.relay.global_expiry = datetime.now() + timedelta(minutes=30)

    def _key(self, key):
        if key == "KEYCODE_BACK":
            if self.keyboard:
                self.keyboard = False
            else:
                self.left_webview = True
        elif key == "KEYCODE_ENTER" and self.focus:
            self._submit()
        elif key == "KEYCODE_DEL" and self.focus:
            self.fields[self.focus] = self.fields[self.focus][:-1]

    def run(self, cmd, *a, **kw):
        res = types.SimpleNamespace(stdout="", stderr="", returncode=0)
        joined = " ".join(cmd)
        if "su" in cmd and cmd[-1].startswith("input tap "):
            _, _, x, y = cmd[-1].split()
            self._tap(int(x), int(y))
        elif "su" in cmd and cmd[-1].startswith("input text "):
            text = (cmd[-1][len("input text "):].replace("%s", " ")
                    .replace("\\@", "@").replace("\\&", "&"))
            if self.focus:
                self.fields[self.focus] += text
        elif cmd[:4] == ["adb", "shell", "input", "keyevent"]:
            for k in cmd[4:]:
                self._key(k)
        elif "input_method" in joined and self.ime_reporting:
            res.stdout = f"mInputShown={'true' if self.keyboard else 'false'}"
        return res

    def sleep(self, s):
        self.clock += s

    def time(self):
        return self.clock


def _run_login(**phone_kw):
    relay = vtr.VWTokenRelay.__new__(vtr.VWTokenRelay)
    relay.vw_email, relay.vw_password, relay.vw_spin = EMAIL, PASSWORD, ""
    relay.mqttc = mock.MagicMock()
    relay.session = relay.script = object()
    relay.global_expiry = None
    relay.refresh_token = relay.code_verifier = None
    phone = FakePhone(relay, **phone_kw)
    relay._dump_ui_xml = phone.dump
    relay._get_foreground_activity = lambda: f"{PKG}/.MainActivity"
    relay._attach_frida_safe = lambda timeout=60: True
    fake_time = types.SimpleNamespace(sleep=phone.sleep, time=phone.time)
    with mock.patch.object(vtr.subprocess, "run", phone.run), \
            mock.patch.object(vtr, "time", fake_time):
        relay._auto_login()
    statuses = [c.args[1] for c in relay.mqttc.publish.call_args_list]
    return phone, statuses


class AutoLoginFlowTests(unittest.TestCase):
    def assert_clean_login(self, phone, statuses):
        self.assertEqual(phone.fields["email"], EMAIL)
        self.assertEqual(phone.fields["password"], PASSWORD)
        self.assertEqual(phone.screen, "home")
        self.assertFalse(phone.left_webview, "BACK pressed with no keyboard")
        self.assertTrue(any('"success"' in s for s in statuses), statuses)

    def test_keyboard_covers_next_is_hidden_first(self):
        """The logged failure: Next clipped behind the keyboard."""
        self.assert_clean_login(*_run_login())

    def test_keyboard_state_unknown_falls_back_to_enter(self):
        """dumpsys gives nothing -> zero-area Next skipped -> Enter."""
        self.assert_clean_login(*_run_login(ime_reporting=False))

    def test_prefilled_email_is_cleared(self):
        self.assert_clean_login(*_run_login(prefill="old@example.com"))

    def test_stuck_email_page_aborts_without_typing_password(self):
        phone, statuses = _run_login(email_advances=False)
        self.assertEqual(phone.fields["email"], EMAIL)  # no password appended
        self.assertNotIn(PASSWORD, phone.fields["email"])
        self.assertEqual(phone.fields["password"], "")
        self.assertTrue(any("did not advance" in s for s in statuses), statuses)


if __name__ == "__main__":
    unittest.main()

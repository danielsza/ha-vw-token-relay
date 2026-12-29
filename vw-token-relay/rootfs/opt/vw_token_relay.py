#!/usr/bin/env python3
"""
VW myVW Token Relay — Frida + MQTT bridge for Home Assistant.

Hooks the VW app's OkHttp3 stack via Frida to capture OAuth tokens,
then publishes them to MQTT for HA consumption. Also accepts MQTT
commands to make direct API calls using the captured tokens.

Play Integrity is enforced on the token endpoint, so tokens CANNOT be
refreshed directly. The app handles PI attestation + refresh; we just
capture the fresh tokens each time it refreshes.

Architecture:
  Phone (VW app + Frida) --USB--> This script --MQTT--> Home Assistant

Requirements (on the machine with USB to phone):
    pip3 install frida==17.32.2 frida-tools==14.13.2 paho-mqtt

Usage:
    python3 vw_token_relay.py --mqtt-host <HA_IP> [--mqtt-port 1883]
"""

import argparse
import hashlib
import json
import logging
import os
import re
import shlex
import signal
import struct
import subprocess
import sys
import threading
import time
import base64
# cryptography no longer needed — XTEA cipher is implemented inline
from datetime import datetime, timedelta
from urllib.request import Request, urlopen
from urllib.error import HTTPError

try:
    import frida
except ImportError:
    print("Install frida: pip3 install frida==17.32.2 frida-tools==14.13.2")
    sys.exit(1)

try:
    import paho.mqtt.client as mqtt
except ImportError:
    print("Install paho-mqtt: pip3 install paho-mqtt")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("vw-relay")


class RedactingFormatter(logging.Formatter):
    """Keeps the configured passwords out of the log, tracebacks included.

    Screen dumps and failed adb commands can both contain them.
    """

    def __init__(self, *args, secrets=(), **kwargs):
        super().__init__(*args, **kwargs)
        variants = set()
        for secret in secrets:
            if not secret or len(secret) < 6:
                continue  # too short to replace without mangling other text
            for form in (secret, adb_escape(secret)):
                variants.update((form, repr(form)[1:-1]))
        self._secrets = sorted(variants, key=len, reverse=True)

    def format(self, record):
        line = super().format(record)
        for secret in self._secrets:
            line = line.replace(secret, "[redacted]")
        return line


def adb_escape(text):
    """Escape text for `adb shell input text`."""
    return text.replace(" ", "%s").replace("@", "\\@").replace("&", "\\&")


def redact_log(*secrets):
    """Mask these values in everything logged from now on."""
    for handler in logging.getLogger().handlers:
        handler.setFormatter(RedactingFormatter(
            "%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S",
            secrets=secrets))


# ── Config (env vars override for HA add-on mode) ─────────────────
VW_PACKAGE = os.environ.get("VW_PACKAGE", "com.vw.carnet.releaseca")
MQTT_TOPIC_PREFIX = "vw"
BASE_URL = os.environ.get("BASE_URL", "https://b-h-s.spr.ca00.p.con-veh.net")

# Region derived from the base URL host: ca00 → Canada, us00 → US.
# The app flavour decides (com.vw.carnet.releaseca → ca00, com.vw.carnet.release
# → us00); keep these in sync with the installed flavour.  All three are
# env-overridable for unusual setups (e.g. en-US locale on a CA account).
_REGION = "US" if ".us00." in BASE_URL else "CA"
VW_USER_COUNTRY = os.environ.get("VW_USER_COUNTRY", _REGION)
VW_USER_LOCALE = os.environ.get("VW_USER_LOCALE", f"en-{_REGION}")
VW_APP_VERSION = os.environ.get("VW_APP_VERSION", "2026.6.12-9207")
# Set from the add-on version at image build time (see Dockerfile).
RELAY_VERSION = os.environ.get("RELAY_VERSION") or "unknown"
# Text on the app's "Enter PIN" sheet, which can cover the Garage on launch
VW_APP_PIN_PROMPT = "type your current PIN"

# A vehicle token this long expired is not going to renew; stop waiting for it
DEAD_TOKEN_MIN = 60

# Texts only the myVW vehicle dashboard shows (its tab bar has no labels).
VW_DASHBOARD_TEXTS = ("Vehicle location", "Driving data", "Vehicle information")

# ── Planned restart of the VW app ────────────────────────────────────
# The app keeps the screen it was showing alive each time it is closed
# and opened again, which the relay does every half hour to renew the
# global token.  Measured on 2026-12-27, 20 hours into one run of the
# app: one more Activity with its ~100 views after each reopen, none
# after a vehicle swap, and 439 MB grown to about 550 MB.  Up to
# v1.61.11 that never added up, because the keepalive restarted the app
# every half hour anyway.  Now the app runs for days, so the relay
# restarts it on purpose: at set times (add-on options app_restart_days
# and app_restart_time), and when the app comes close to running out of
# memory (app_restart_on_low_memory).
APP_RESTART_DAYS = os.environ.get("APP_RESTART_DAYS", "sun")
APP_RESTART_TIME = os.environ.get("APP_RESTART_TIME", "03:00")
APP_RESTART_ON_LOW_MEMORY = os.environ.get("APP_RESTART_ON_LOW_MEMORY", "true")
# A planned restart that cannot be done at its time (relay paused, remote
# start running, phone away) is done as soon as it can be within this
# many hours and dropped after that, so it never moves into the day.
PLANNED_RESTART_WINDOW_HOURS = 2
# An app started this recently is not restarted: not for the plan, where
# there is nothing to clear yet, and not for memory, where a restart
# evidently does not help.
APP_RESTART_MIN_APP_AGE_MIN = 60
# How often the app's memory is read.
APP_MEMORY_CHECK_MINUTES = 30
# The app gains about 1.3 MB of Java heap with every reopen, some 60 MB
# a day (2026-12-27: 11 MB three minutes after a start, 61 MB after 21.7
# hours and 43 reopens), and Android lets it have 512 MB.  So a week is
# about as long as it lasts.  Once the heap in use has reached this share
# of the most the app may have, the app is restarted at the planned time
# of day on whatever day it is, rather than at some hour of the day when
# memory gets tight.
APP_HEAP_QUIET_RESTART_PCT = 50
# Memory is tight when the Java heap the app has in use reaches this
# share of the most Android lets it have (at 100 it crashes with an
# OutOfMemoryError)...
APP_HEAP_RESTART_PCT = 75
# ...or when the phone has this little of its memory left and the app
# holds at least that share of it.
PHONE_MEMORY_LOW_PCT = 10
APP_SHARE_OF_PHONE_PCT = 15
# At most one restart for memory in this many hours, so that a phone
# that is short of memory for another reason does not get the app
# restarted over and over.
APP_MEMORY_RESTART_GAP_HOURS = 6

_WEEKDAY_NAMES = ("monday", "tuesday", "wednesday", "thursday", "friday",
                  "saturday", "sunday")
# One adb call: the app's process, its memory as Android counts it, and
# the phone's memory.  The three parts are separated by "---" lines.
_APP_MEMORY_COMMAND = (
    "ps -A -o PID,ETIME,RSS,NAME | grep -F {pkg}; echo ---; "
    "dumpsys meminfo {pkg} | grep -E 'Dalvik Heap|TOTAL PSS|Activities:'; "
    "echo ---; grep -E 'MemTotal|MemAvailable' /proc/meminfo"
)
_APP_HEAP_LIMIT_COMMAND = (
    "getprop dalvik.vm.heapsize; getprop dalvik.vm.heapgrowthlimit; "
    "dumpsys package {pkg} | grep -c LARGE_HEAP"
)


def _parse_restart_days(text):
    """Days of the week (0 = Monday ... 6 = Sunday) from the
    app_restart_days option.

    "sun", "mon,thu", "Monday Thursday" or "daily"; "off", "none" or
    nothing for no planned restart.  Raises ValueError for anything else.
    """
    text = (text or "").strip().lower()
    if text in ("", "off", "none", "never", "no", "false"):
        return frozenset()
    if text in ("daily", "everyday", "every day", "all"):
        return frozenset(range(7))
    days = set()
    for word in re.split(r"[,;\s]+", text):
        if not word:
            continue
        found = [day for day, name in enumerate(_WEEKDAY_NAMES)
                 if len(word) >= 3 and name.startswith(word)]
        if len(found) != 1:
            raise ValueError("not a day of the week: %r" % word)
        days.add(found[0])
    return frozenset(days)


def _parse_restart_time(text):
    """(hour, minute) from the app_restart_time option: "03:00", "3:00"."""
    m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*", text or "")
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise ValueError("not a time of day (HH:MM): %r" % (text,))
    return int(m.group(1)), int(m.group(2))


def _restart_slot_at_or_before(now, days, at):
    """The latest planned restart time that is not after `now`, or None."""
    for back in range(8):
        slot = (now - timedelta(days=back)).replace(
            hour=at[0], minute=at[1], second=0, microsecond=0)
        if slot <= now and slot.weekday() in days:
            return slot
    return None


def _restart_slot_after(now, days, at):
    """The first planned restart time after `now`, or None."""
    for ahead in range(8):
        slot = (now + timedelta(days=ahead)).replace(
            hour=at[0], minute=at[1], second=0, microsecond=0)
        if slot > now and slot.weekday() in days:
            return slot
    return None


def _parse_elapsed(text):
    """Seconds from the ELAPSED column of ps: [[days-]hours:]minutes:seconds."""
    m = re.fullmatch(r"(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)", (text or "").strip())
    if not m:
        return None
    days, hours, minutes, seconds = (int(g) if g else 0 for g in m.groups())
    return ((days * 24 + hours) * 60 + minutes) * 60 + seconds


def _parse_heap_size_mb(text):
    """Megabytes from a dalvik.vm.heap* property: "512m", "1g", "268435456"."""
    m = re.fullmatch(r"\s*(\d+)\s*([kmg]?)b?\s*", (text or "").lower())
    if not m or int(m.group(1)) == 0:
        return None
    megabytes = {"": 1 / (1024 * 1024), "k": 1 / 1024, "m": 1, "g": 1024}
    return int(m.group(1)) * megabytes[m.group(2)]


def _parse_heap_limit_mb(output):
    """The most Java heap Android lets the app use, in MB, from the output
    of _APP_HEAP_LIMIT_COMMAND, or None.

    That is dalvik.vm.heapsize for an app that asks for a large heap (the
    VW app does) and dalvik.vm.heapgrowthlimit for any other.  When it
    cannot be told which applies, the smaller one is taken: a restart
    that comes early does no harm.
    """
    lines = [line.strip() for line in (output or "").splitlines()]
    lines += [""] * (3 - len(lines))
    large, normal = _parse_heap_size_mb(lines[0]), _parse_heap_size_mb(lines[1])
    if lines[2].isdigit():
        if int(lines[2]) > 0 and large:
            return large
        return normal or large
    known = [size for size in (large, normal) if size]
    return min(known) if known else None


def _parse_app_memory(output, package, now):
    """The VW app's memory from the output of _APP_MEMORY_COMMAND, in MB.

    None when the app is not running.  Figures that are missing from the
    output are left out.
    """
    parts = [[]]
    for line in (output or "").splitlines():
        if line.strip() == "---":
            parts.append([])
        else:
            parts[-1].append(line.strip())
    parts += [[]] * (3 - len(parts))

    mem = {}
    for line in parts[0]:
        cols = line.split()
        # PID ELAPSED RSS NAME; other processes of the package have a
        # longer name (com.example.app:service).
        if len(cols) == 4 and cols[3] == package and cols[0].isdigit():
            uptime = _parse_elapsed(cols[1])
            if uptime is not None:
                mem["pid"] = int(cols[0])
                mem["uptime_s"] = uptime
                mem["started_at"] = now - timedelta(seconds=uptime)
                if cols[2].isdigit():
                    mem["rss_mb"] = round(int(cols[2]) / 1024, 1)
                break
    if "pid" not in mem:
        return None

    for line in parts[1]:
        if line.startswith("Dalvik Heap"):
            # ... Heap Size, Heap Alloc, Heap Free are the last three
            # columns, whatever comes before them on this Android.
            numbers = [int(n) for n in line.split()[2:] if n.isdigit()]
            if len(numbers) >= 3:
                mem["java_heap_mb"] = round(numbers[-2] / 1024, 1)
        m = re.search(r"TOTAL PSS:\s*(\d+)", line)
        if m:
            mem["pss_mb"] = round(int(m.group(1)) / 1024, 1)
        m = re.search(r"Activities:\s*(\d+)", line)
        if m:
            mem["activities"] = int(m.group(1))
    for line in parts[2]:
        m = re.match(r"(MemTotal|MemAvailable):\s*(\d+)\s*kB", line)
        if m:
            key = "phone_total_mb" if m.group(1) == "MemTotal" else "phone_available_mb"
            mem[key] = round(int(m.group(2)) / 1024)
    return mem


def _describe_app_memory(mem):
    """A reading of the app's memory in one line, for the log."""
    parts = ["up %.1f h" % (mem["uptime_s"] / 3600)]
    if mem.get("rss_mb") is not None:
        parts.append("%d MB" % mem["rss_mb"])
    heap, limit = mem.get("java_heap_mb"), mem.get("java_heap_limit_mb")
    if heap is not None and limit:
        parts.append("Java heap %d of %d MB (%d%%)" % (heap, limit, heap * 100 // limit))
    elif heap is not None:
        parts.append("Java heap %d MB" % heap)
    if mem.get("activities") is not None:
        parts.append("%d activit%s" % (mem["activities"],
                                       "y" if mem["activities"] == 1 else "ies"))
    if mem.get("phone_available_mb") is not None and mem.get("phone_total_mb"):
        parts.append("phone has %d of %d MB free"
                     % (mem["phone_available_mb"], mem["phone_total_mb"]))
    return ", ".join(parts)


def _app_memory_filling(mem):
    """Why the app should be restarted for memory at the next quiet time,
    in words, or None: its Java heap is at APP_HEAP_QUIET_RESTART_PCT of
    its limit or more."""
    heap, limit = mem.get("java_heap_mb"), mem.get("java_heap_limit_mb")
    if heap is not None and limit and heap * 100 >= limit * APP_HEAP_QUIET_RESTART_PCT:
        return ("its Java heap is at %d%% of its %d MB limit"
                % (heap * 100 // limit, limit))
    return None


def _app_memory_tight(mem):
    """Why the app should be restarted for memory at once, in words, or
    None."""
    heap, limit = mem.get("java_heap_mb"), mem.get("java_heap_limit_mb")
    if heap is not None and limit and heap * 100 >= limit * APP_HEAP_RESTART_PCT:
        return ("its Java heap is at %d%% of its %d MB limit"
                % (heap * 100 // limit, limit))
    total, left, held = (mem.get("phone_total_mb"), mem.get("phone_available_mb"),
                         mem.get("rss_mb"))
    if (total and left is not None and held is not None
            and left * 100 <= total * PHONE_MEMORY_LOW_PCT
            and held * 100 >= total * APP_SHARE_OF_PHONE_PCT):
        return ("the phone has %d%% of its memory left and the app holds %d MB"
                % (left * 100 // total, held))
    return None

# Respect LOG_LEVEL env var from add-on config
_log_level = os.environ.get("LOG_LEVEL", "info").upper()
if _log_level in ("DEBUG", "INFO", "WARNING", "ERROR"):
    logging.getLogger().setLevel(getattr(logging, _log_level))

# Default headers the VW API expects on every request.
# These are LAST-RESORT fallbacks — the relay dynamically reads the actual
# device values from the phone via ADB at startup (_populate_device_headers),
# and the Frida agent captures live headers from the VW app's HTTP requests
# (captureAppHeaders in agent.js v3.4).  Priority: Frida > ADB > these.
# NOTE: x-user-country/x-user-locale must match the region of the tokens —
# sending CA headers with US tokens (or vice versa) gets market-gating 403s
# from the middleware, which the keepalive misreads as a PI failure.
VW_API_HEADERS = {
    "x-user-agent": "mobile-android",
    "x-app-uuid": "ff11f6c3-d7b8-4a93-aac7-475783fab95b",
    "x-user-country": VW_USER_COUNTRY,
    "x-app-version": VW_APP_VERSION,
    "x-app-device-model": "moto g15",
    "x-app-device-os": "35",
    "x-user-locale": VW_USER_LOCALE,
    "Content-Type": "application/json;charset=UTF-8",
}

# ── Frida JS payload ───────────────────────────────────────────────
FRIDA_SCRIPT = r"""
'use strict';

// ── Wait for ART runtime then install hooks ──
// On Android 16+, the Java bridge global may not exist until
// libart.so is fully loaded. We poll with a long window.
var _javaRetries = 0;
var _maxRetries = 60;  // 60 x 500ms = 30 seconds

function _checkModules() {
    // Log what modules are loaded for diagnostics
    try {
        var mods = Process.enumerateModules();
        var artMod = null;
        var names = [];
        for (var i = 0; i < mods.length; i++) {
            var n = mods[i].name;
            if (n.indexOf('art') !== -1 || n.indexOf('java') !== -1 || n.indexOf('dex') !== -1) {
                names.push(n);
            }
            if (n === 'libart.so') artMod = mods[i];
        }
        send({ type: 'status', msg: 'ART modules: ' + (names.length > 0 ? names.join(', ') : 'none found') + ' (total: ' + mods.length + ' modules)' });
        return artMod !== null;
    } catch (e) {
        send({ type: 'status', msg: 'Module enum error: ' + e });
        return false;
    }
}

function _waitForJava(fn) {
    _javaRetries++;

    // First attempt: log loaded modules for diagnostics
    if (_javaRetries === 1) {
        _checkModules();
    }

    if (typeof Java !== 'undefined') {
        if (Java.available) {
            send({ type: 'status', msg: 'Java bridge available (attempt ' + _javaRetries + ')' });
            try {
                Java.perform(fn);
                send({ type: 'status', msg: 'Java.perform() OK — hooks installed' });
            } catch (e) {
                send({ type: 'status', msg: 'Java.perform() error: ' + e });
            }
            return;
        } else {
            send({ type: 'status', msg: 'Java exists but not yet available (attempt ' + _javaRetries + ')' });
        }
    }

    if (_javaRetries <= _maxRetries) {
        if (_javaRetries === 1 || _javaRetries % 10 === 0) {
            send({ type: 'status', msg: 'Waiting for Java bridge (attempt ' + _javaRetries + '/' + _maxRetries + ', typeof=' + (typeof Java) + ')...' });
            if (_javaRetries % 10 === 0) _checkModules();
        }
        setTimeout(function() { _waitForJava(fn); }, 500);
    } else {
        _checkModules();
        send({ type: 'status', msg: 'FATAL: Java bridge not available after ' + _maxRetries + ' attempts (typeof Java=' + (typeof Java) + ')' });
    }
}

_waitForJava(function () {
    var Bridge = Java.use('okhttp3.internal.http.BridgeInterceptor');
    var JLong  = Java.use('java.lang.Long');
    var PEEK   = JLong.parseLong('131072');

    // Lazily resolve okio.Buffer — may be obfuscated in some builds
    var BufferClass = null;
    try { BufferClass = Java.use('okio.Buffer'); } catch(e) {}
    // Try shaded/relocated okio paths
    if (!BufferClass) try { BufferClass = Java.use('okhttp3.internal.okio.Buffer'); } catch(e) {}
    if (!BufferClass) try { BufferClass = Java.use('o.Buffer'); } catch(e) {}

    // Known API path prefixes
    var API_PATHS = [
        '/oidc/',            // OAuth token exchange
        '/account/v1/',      // garage / vehicle list
        '/rrs/v1/',          // privileges / capabilities
        '/rvs/v1/',          // vehicle status (doors, windows, lights, odometer, location, power)
        '/ev/v1/',           // EV climate + charging
        '/lockunlock/v1/',   // lock/unlock commands + status
        '/honkandflash/',    // honk and flash
        '/fas/v1/',          // features
        '/climatisation/',   // climatisation commands
        '/charging/',        // charging commands
        '/mps/v1/',          // legacy commands (remote start?)
        '/ss/v1/',           // SPIN / session
        '/pairing/',         // device pairing (remote start)
        '/rst/v1/',          // remote engine start
        '/res/v1/',          // remote engine start (legacy)
        '/vhs/',             // vehicle health
        '/history/v1/',      // remote operation history
        '/pair/v1/',         // device pairing
    ];

    function isApiUrl(u) {
        for (var i = 0; i < API_PATHS.length; i++) {
            if (u.indexOf(API_PATHS[i]) !== -1) return true;
        }
        return false;
    }

    function getRequestBody(req) {
        try {
            var body = req.body();
            if (body === null) return null;

            // Strategy 1: okio.Buffer (if resolved)
            if (BufferClass) {
                try {
                    var buffer = BufferClass.$new();
                    body.writeTo(buffer);
                    return buffer.readUtf8();
                } catch(e1) {}
            }

            // Strategy 2: FormBody — use its own API to reconstruct the body
            // Works even when okio is obfuscated; the body object's actual class
            // is FormBody with size()/encodedName()/encodedValue() methods.
            try {
                var ActualClass = Java.use(body.getClass().getName());
                var typed = Java.cast(body, ActualClass);
                var sz = typed.size();
                var parts = [];
                for (var i = 0; i < sz; i++) {
                    parts.push(typed.encodedName(i) + '=' + typed.encodedValue(i));
                }
                if (parts.length > 0) return parts.join('&');
            } catch(e2) {}

            // Strategy 3: find okio.Buffer via the body's own classloader
            try {
                var cl = body.getClass().getClassLoader();
                var bufCls = cl.loadClass('okio.Buffer');
                var DynBuffer = Java.use(bufCls.getName());
                var buf = DynBuffer.$new();
                body.writeTo(buf);
                return buf.readUtf8();
            } catch(e3) {}

            // Fallback: just report content type and length
            var ct = body.contentType();
            var cl2 = body.contentLength();
            return '(body: type=' + ct + ', len=' + cl2 + ', buffer not available)';
        } catch (e) {
            return '(error reading body: ' + e + ')';
        }
    }

    function getHeaders(hdrs) {
        var result = {};
        for (var i = 0; i < hdrs.size(); i++) {
            result[hdrs.name(i)] = hdrs.value(i);
        }
        return result;
    }

    // Smaller peek for API responses (32KB) — less native memory pressure
    var API_PEEK = JLong.parseLong('32768');

    // ── Dynamic header capture ──
    // Capture the VW app's own HTTP headers so the relay mirrors them
    // instead of using hardcoded values.  Sent once after attach and
    // again whenever a header value changes (e.g. after an app update).
    var _lastAppHeaders = null;
    var VW_HEADER_NAMES = [
        'x-user-agent', 'x-app-uuid', 'x-user-country',
        'x-app-version', 'x-app-device-model', 'x-app-device-os',
        'x-user-locale', 'Content-Type', 'User-Agent'
    ];

    function captureAppHeaders(hdrs) {
        var captured = {};
        var count = 0;
        for (var i = 0; i < hdrs.size(); i++) {
            var hName = hdrs.name(i);
            var hLower = hName.toLowerCase();
            for (var j = 0; j < VW_HEADER_NAMES.length; j++) {
                if (hLower === VW_HEADER_NAMES[j].toLowerCase()) {
                    captured[hName] = hdrs.value(i);
                    count++;
                    break;
                }
            }
        }
        if (count === 0) return;
        // Only send if changed from last capture
        var sig = JSON.stringify(captured);
        if (sig !== _lastAppHeaders) {
            _lastAppHeaders = sig;
            send({ type: 'app_headers', headers: captured });
        }
    }

    Bridge.intercept.implementation = function (chain) {
        var resp;
        try {
            var req  = chain.request();
            var url  = req.url().toString();
            var method = req.method();
            resp = this.intercept(chain);

            // ── Capture Authorization headers → fresh access tokens ──
            var hdrs = req.headers();

            // ── Capture app headers from VW API requests ──
            if (isApiUrl(url)) {
                captureAppHeaders(hdrs);
            }
            for (var i = 0; i < hdrs.size(); i++) {
                if (hdrs.name(i) === 'Authorization') {
                    var val = hdrs.value(i);
                    if (val.length > 50) {
                        send({ type: 'auth_header', url: url, token: val.substring(7) });
                    }
                    break;
                }
            }

            // ── Capture OIDC token responses (access + refresh tokens) ──
            if (url.indexOf('/oidc/') !== -1) {
                try {
                    var reqBody = getRequestBody(req);
                    send({ type: 'token_response', url: url, method: method, requestBody: reqBody, body: resp.peekBody(PEEK).string() });
                } catch (e) {}
                return resp;
            }

            // ── Capture known API responses for relay operation ──
            // NOTE: full_traffic capture removed — was causing native crashes
            // (Bad access due to invalid address) in OkHttp pool threads via
            // aggressive peekBody() on every VW domain response.
            // Remote start discovery is complete; only API paths needed now.

            // Lightweight: capture idToken from URL query params (no body read)
            if (url.indexOf('idToken=') !== -1) {
                send({ type: 'id_token_url', url: url });
            }

            if (isApiUrl(url)) {
                try {
                    // Capture request body for /ss/ endpoints (SpinService)
                    var reqBodyStr = null;
                    if (url.indexOf('/ss/v1/') !== -1 && method !== 'GET') {
                        reqBodyStr = getRequestBody(req);
                    }
                    var msg = { type: 'api_response', url: url, method: method, body: resp.peekBody(API_PEEK).string() };
                    if (reqBodyStr) {
                        msg.requestBody = reqBodyStr;
                        msg.requestHeaders = getHeaders(req.headers());
                    }
                    send(msg);
                } catch (e) {}
            }

        } catch (outerErr) {
            // Top-level catch — prevent any hook error from crashing the app
            send({ type: 'hook_error', error: '' + outerErr });
        }
        return resp;
    };

    send({ type: 'status', msg: 'Hooks installed — token + API capture active' });
});

// ── RPC exports for remote start signing ──────────────────────────
rpc.exports = {
    // List all Android KeyStore aliases (for discovery)
    listKeystoreAliases: function () {
        var retval = null;
        Java.performNow(function () {
            try {
                var KeyStore = Java.use('java.security.KeyStore');
                var ks = KeyStore.getInstance('AndroidKeyStore');
                ks.load(null);
                var aliases = ks.aliases();
                var result = [];
                while (aliases.hasMoreElements()) {
                    result.push(aliases.nextElement().toString());
                }
                retval = JSON.stringify(result);
            } catch (e) {
                retval = JSON.stringify({ error: e.toString() });
            }
        });
        return retval || JSON.stringify({ error: 'Java.performNow returned without setting result' });
    },

    // Read SharedPreferences to find vehicle selection state
    readSharedPrefs: function (prefName) {
        var retval = null;
        Java.performNow(function () {
            try {
                var ActivityThread = Java.use('android.app.ActivityThread');
                var app = ActivityThread.currentApplication();
                var context = app.getApplicationContext();

                // List all SharedPreferences files if no name given
                if (!prefName || prefName === '') {
                    var prefsDir = context.getFilesDir().getParent() + '/shared_prefs';
                    var File = Java.use('java.io.File');
                    var dir = File.$new(prefsDir);
                    var files = dir.list();
                    var names = [];
                    if (files) {
                        for (var i = 0; i < files.length; i++) {
                            names.push(files[i].toString());
                        }
                    }
                    retval = JSON.stringify({ prefs_dir: prefsDir, files: names });
                    return;
                }

                // Read a specific SharedPreferences file
                var Context = Java.use('android.content.Context');
                var prefs = context.getSharedPreferences(prefName, 0);
                var allEntries = prefs.getAll();
                var map = {};
                var iterator = allEntries.entrySet().iterator();
                while (iterator.hasNext()) {
                    var entry = iterator.next();
                    var key = entry.getKey().toString();
                    var val = entry.getValue();
                    map[key] = val !== null ? val.toString() : null;
                }
                retval = JSON.stringify({ name: prefName, entries: map });
            } catch (e) {
                retval = JSON.stringify({ error: e.toString() });
            }
        });
        return retval || JSON.stringify({ error: 'Java.performNow returned without setting result' });
    },

    // Execute JS in React Native bridge (for navigation control)
    evalReactNative: function (jsCode) {
        var retval = null;
        Java.performNow(function () {
            try {
                // Find the CatalystInstance to evaluate JS
                var CatalystInstanceImpl = null;
                try { CatalystInstanceImpl = Java.use('com.facebook.react.bridge.CatalystInstanceImpl'); } catch(e) {}

                if (CatalystInstanceImpl) {
                    // Find running instances
                    Java.choose('com.facebook.react.bridge.CatalystInstanceImpl', {
                        onMatch: function (instance) {
                            try {
                                // loadScriptFromAssets doesn't work, but we can use NativeModules
                                retval = JSON.stringify({ found: true, msg: 'CatalystInstance found but direct JS eval not available. Use NativeModules approach.' });
                            } catch (e) {
                                retval = JSON.stringify({ error: 'instance eval failed: ' + e });
                            }
                        },
                        onComplete: function () {}
                    });
                }

                // Alternative: enumerate React Native modules
                if (!retval) {
                    var ReactContext = null;
                    try { ReactContext = Java.use('com.facebook.react.bridge.ReactContext'); } catch(e) {}
                    if (ReactContext) {
                        Java.choose('com.facebook.react.bridge.ReactContext', {
                            onMatch: function (ctx) {
                                try {
                                    var modules = ctx.getNativeModules();
                                    var names = [];
                                    var iterator = modules.entrySet().iterator();
                                    var count = 0;
                                    while (iterator.hasNext() && count < 50) {
                                        var entry = iterator.next();
                                        names.push(entry.getKey().toString());
                                        count++;
                                    }
                                    retval = JSON.stringify({ react_modules: names, total: modules.size() });
                                } catch (e) {
                                    retval = JSON.stringify({ error: 'module enum failed: ' + e });
                                }
                            },
                            onComplete: function () {}
                        });
                    }
                }

                if (!retval) retval = JSON.stringify({ error: 'No React Native bridge found' });
            } catch (e) {
                retval = JSON.stringify({ error: e.toString() });
            }
        });
        return retval || JSON.stringify({ error: 'Java.performNow returned without setting result' });
    },

    // Sign data with the VW pairing key from Android KeyStore
    // dataBase64: base64-encoded bytes to sign
    // alias: KeyStore alias (discovered via listKeystoreAliases)
    signWithKeystore: function (dataBase64, alias) {
        var retval = null;
        Java.performNow(function () {
            try {
                var KeyStore = Java.use('java.security.KeyStore');
                var Signature = Java.use('java.security.Signature');
                var Base64 = Java.use('android.util.Base64');

                var ks = KeyStore.getInstance('AndroidKeyStore');
                ks.load(null);

                if (!ks.containsAlias(alias)) {
                    retval = JSON.stringify({ error: 'alias_not_found', alias: alias });
                    return;
                }

                var entry = ks.getEntry(alias, null);
                // Detect key type and use appropriate algorithm
                var privateKey = Java.cast(entry, Java.use('java.security.KeyStore$PrivateKeyEntry')).getPrivateKey();
                var keyAlgo = privateKey.getAlgorithm();

                var sigAlgo;
                if (keyAlgo === 'EC') {
                    sigAlgo = 'SHA256withECDSA';
                } else if (keyAlgo === 'RSA') {
                    sigAlgo = 'SHA256withRSA';
                } else {
                    sigAlgo = 'SHA256with' + keyAlgo;
                }

                var sig = Signature.getInstance(sigAlgo);
                sig.initSign(privateKey);
                var dataBytes = Base64.decode(dataBase64, 0);
                sig.update(dataBytes);
                var sigBytes = sig.sign();
                var sigB64 = Base64.encodeToString(sigBytes, 2); // NO_WRAP
                retval = JSON.stringify({ signature: sigB64, algorithm: sigAlgo, keyType: keyAlgo });
            } catch (e) {
                retval = JSON.stringify({ error: e.toString() });
            }
        });
        return retval || JSON.stringify({ error: 'Java.performNow returned without setting result' });
    },
};
"""

# Path to compiled Frida agent (bundled frida-java-bridge for Frida 17+)
COMPILED_AGENT_PATH = "/opt/compiled_agent.js"


# ── uiautomator dump helpers (pure functions — see tests/) ────────
_BOUNDS_RE = re.compile(r'\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]')


def parse_bounds(bounds_str):
    """'[x1,y1][x2,y2]' -> (x1, y1, x2, y2), or None if unparseable."""
    m = _BOUNDS_RE.match(bounds_str or "")
    return tuple(int(g) for g in m.groups()) if m else None


def bounds_tappable(bounds_str):
    """True if the element has a non-zero on-screen area.

    uiautomator reports elements that are covered by the soft keyboard (or
    scrolled out of the viewport) with collapsed bounds, e.g. the OIDC
    "Next" button as [335,1371][745,1371] — zero height, pinned to the
    keyboard's top edge.  Tapping the "centre" of such a node lands on the
    keyboard and the page never advances.
    """
    b = parse_bounds(bounds_str)
    return bool(b) and b[2] > b[0] and b[3] > b[1]


def ime_shown(dumpsys_input_method):
    """Parse `dumpsys input_method`: True/False if the soft keyboard is
    showing, None if the output doesn't say."""
    out = dumpsys_input_method or ""
    # Use the FIRST occurrence: newer Android versions append event history
    # below the live service state, and a stale "=true" there must not
    # count (a false positive makes _hide_keyboard press BACK and leave
    # the login WebView).
    for pattern in (r'\bmInputShown=(true|false)',
                    r'\bmIsInputViewShown=(true|false)'):
        m = re.search(pattern, out)
        if m:
            return m.group(1) == "true"
    return None


def find_password_field(xml_str, email=None):
    """Pick the OIDC password input from a uiautomator dump.

    Returns (cx, cy, bounds, attrs) or None.  Only tappable EditTexts are
    considered, ranked: password="true" > resource-id containing
    "password" > empty field.  A field already holding the account email is
    never returned — that is the email page still showing, and typing the
    password into it is what produced "email+password in the email box".
    While such a field is on screen, an anonymous empty EditText is not
    trusted either; only an explicit password field counts.
    """
    import xml.etree.ElementTree as ET
    if not xml_str:
        return None
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    email_l = (email or "").strip().lower()
    email_page_visible = False
    candidates = []  # (rank, order, (cx, cy, bounds, attrs))
    for order, node in enumerate(root.iter("node")):
        a = node.attrib
        if "EditText" not in a.get("class", ""):
            continue
        bounds = a.get("bounds", "")
        if not bounds_tappable(bounds):
            continue
        text = a.get("text", "").strip()
        if email_l and text.lower() == email_l:
            email_page_visible = True
            continue
        if a.get("password", "false") == "true":
            rank = 0
        elif "password" in a.get("resource-id", "").lower():
            rank = 1
        elif not text:
            rank = 2
        else:
            continue  # unknown non-empty field — don't type a password into it
        x1, y1, x2, y2 = parse_bounds(bounds)
        candidates.append((rank, order,
                           ((x1 + x2) // 2, (y1 + y2) // 2, bounds, a)))

    if email_page_visible:
        candidates = [c for c in candidates if c[0] < 2]
    if not candidates:
        return None
    candidates.sort(key=lambda c: (c[0], c[1]))
    return candidates[0][2]


class VWTokenRelay:
    def __init__(self, mqtt_host, mqtt_port=1883, mqtt_user=None, mqtt_pass=None,
                 vw_email=None, vw_password=None, vw_spin=None,
                 google_email=None, google_password=None):
        self.mqtt_host = mqtt_host
        self.mqtt_port = mqtt_port
        self.mqtt_user = mqtt_user
        self.mqtt_pass = mqtt_pass

        # Auto-login credentials (for 30-day re-auth)
        self.vw_email = vw_email
        self.vw_password = vw_password
        self.vw_spin = vw_spin

        # Google account credentials (for PI credential refresh)
        self.google_email = google_email
        self.google_password = google_password

        # PIF health tracking
        self._last_token_time = None  # set on every fresh token capture
        self._started_at = datetime.now()  # staleness baseline until then
        self._pif_reboot_cooldown = None  # prevent reboot loops
        self._pif_fix_attempts = 0        # count consecutive auto-fix cycles
        self._entry_stuck_count = 0       # consecutive EntryActivity stuck events
        self._last_clear_data_time = None # last manual clear_data time
        self._login_flow_active = None   # timestamp when AzsCallbackActivity seen
        # v1.59.0: distinguish "app logged out (recoverable)" from real PI loss
        self._last_login_screen_seen = None   # last time app was seen logged out / in a login flow
        self._consecutive_login_failures = 0  # auto-login attempts in a row that didn't yield fresh tokens

        # Silent-detach recovery tracking
        self._last_recovery_time = None   # prevents recovery storm on slow phone
        self._keepalive_recovering = False  # set during keepalive recovery to suppress _on_detached reattach loop
        self._starvation_recovery_active = False  # lets starvation handler bypass maintenance check in _wake_app_full_restart
        self._prev_frida_diag = None      # previous rehook() diag snapshot for delta comparison

        # Phone health tracking
        self._phone_down_since = None     # when phone was first detected as down
        self._phone_down_notified = False # whether we already sent "phone down" alert
        self._phone_recovery_in_progress = False  # prevent concurrent recovery attempts

        # v1.61.0: Auto-pause on repeated login failures
        self._auto_paused = False         # True when auto-paused (vs manual maintenance)
        self._auto_pause_threshold = 10   # consecutive login failures before auto-pause
        self._auto_pause_notified = False # whether auto-pause notification was sent
        self._playstore_recovery_attempted = False  # prevent repeated Play Store recovery
        self._playstore_signin_attempted = False   # prevent repeated Play Store sign-in
        self._last_auto_pause_time = None  # when auto-pause was last triggered

        # v1.61.5: Starvation recovery + notification
        self._consecutive_starvation_recoveries = 0  # how many starvation recoveries without fresh tokens
        self._starvation_notified = False  # whether starvation notification was sent

        # Pipeline health tracking (for HA auto-recovery automation)
        self._consecutive_api_failures = 0  # count of consecutive 401/403 from proactive validation
        self._last_successful_api_call = None  # last time proactive validation succeeded
        self._recovery_attempts_since_success = 0  # how many recovery cycles since last good data

        # Token state — keyed by vehicle ID
        self.tokens = {}       # {vehicle_id: {"token": str, "expiry": datetime}}
        self.global_token = None  # most recent non-vehicle-scoped token
        self.global_expiry = None
        self.refresh_token = None
        self.id_token = None
        self.code_verifier = None  # PKCE verifier from OIDC token exchange
        self.play_integrity_token = None  # PI token from OIDC token grant request
        self.idp_client_id = None   # OIDC client_id captured from app token requests
        self.idp_token_url = None   # OIDC token endpoint URL captured from app traffic
        self.vehicle_ids = []
        self._vehicle_vins = {}     # vehicle id -> VIN, from the garage
        self.user_id = None

        # Vehicle data cache — keyed by vehicle ID
        self.vehicle_data = {}  # {vehicle_id: {endpoint: response_dict}}

        # Dynamic VW API headers captured from the actual VW app via Frida.
        # Overrides the hardcoded VW_API_HEADERS defaults so the relay always
        # mirrors whatever headers the app sends (e.g. after an app update).
        self._app_headers = {}   # {header_name: value}
        self._frida_header_keys = set()

        # Pairing data (pairingId, pairingKeySeed, mobileAppId) per vehicle,
        # taken from the app's own pairing responses while the relay runs.
        # vw/cmd/get_pairing reads it, and a short vehicle id is looked up
        # among its keys as a last resort (_resolve_vehicle_id).
        self._cached_pairings = {}

        # Frida
        self.session = None
        self.script = None
        self.device = None
        self._expect_gc_crash = False  # set after token capture; suppresses reattach on ART GC crash

        # MQTT
        self.mqttc = None

        self._lock = threading.RLock()
        self._running = True

        # Maintenance mode: when set, the keepalive/auto-login loop pauses
        # touching the screen so long-running UI tasks (e.g. Google account
        # refresh) can drive Settings without the loop relaunching the VW app.
        self._maintenance = threading.Event()
        # Recovery wakeup: poked by _on_detached to wake the keepalive thread
        # immediately instead of waiting for the 3-minute sleep to expire.
        # This ensures the keepalive thread is the SOLE owner of Frida
        # recovery — no competing reattach loops from callback threads.
        self._recovery_event = threading.Event()
        # 2FA relay: a verification code supplied by the user via the web UI
        # (published to vw/cmd/twofa_code) during a Google account refresh.
        self._twofa_code = None
        self._twofa_event = threading.Event()

        # Periodic vehicle swap: rotate the VW app between vehicles so
        # Frida captures fresh tokens for both.  The swap skips if a UI
        # remote start is in progress or maintenance mode is active.
        #
        # A vehicle token lives 30 minutes.  Swapping after 25 gives the
        # next car its token while the old one still has 5 minutes to run,
        # so the car on screen is never without one.  The car that comes on
        # screen gets a full 30-minute token as long as its previous token
        # has run out, which with two cars it did 20 minutes earlier
        # (measured 2026-12-26: a swap 25 minutes into a token gave the
        # other car 30 minutes).  A car whose token is still valid keeps it
        # and gets nothing from a swap, so its turn waits for that token to
        # run out (see _vehicle_swap_due).
        self._vehicle_swap_interval = 25  # minutes between swaps
        self._last_vehicle_swap = None    # datetime of last swap
        self._vehicle_swap_enabled = True
        self._swap_postponed_for = None   # (car, expiry) last logged as waited for
        # The car the app is showing: the one whose token it last sent.
        self._on_screen_vid = None
        # What the keepalive last started a cycle early for (see
        # _next_keepalive_wait), and the expiry it last reopened the app
        # for (see _reopen_app_if_expired).
        self._hurried_for = None
        self._reopened_for = None
        # Ordered list of vehicle UUIDs to rotate through.
        # The swap cycles through this list round-robin.
        self._swap_vehicle_list = []  # populated from vehicle_ids once known
        self._swap_vehicle_index = 0  # index into _swap_vehicle_list

        # Planned restart of the VW app (see APP_RESTART_DAYS above)
        try:
            self._app_restart_days = _parse_restart_days(APP_RESTART_DAYS)
            self._app_restart_time = _parse_restart_time(APP_RESTART_TIME)
        except ValueError as e:
            log.warning("APP_RESTART: cannot read the planned restart (%s) — "
                        "no planned restart until that is corrected", e)
            self._app_restart_days = frozenset()
            self._app_restart_time = (3, 0)
        self._app_restart_on_low_memory = (
            APP_RESTART_ON_LOW_MEMORY.strip().lower() not in ("false", "0", "no", "off"))
        self._planned_restart_handled = None  # planned time dealt with (done, not needed, or missed)
        self._quiet_time_handled = None       # same for the daily look at a filling heap
        self._app_restart_requested = False   # set by vw/cmd/app_restart, done by the keepalive
        self._app_restart_running = False     # the app is being restarted on purpose
        self._app_restart_waiting = None      # (reason, what is in the way) last logged
        self._last_app_restart = None         # what vw/app_restart last said
        self._last_memory_restart = None      # datetime of the last restart for memory
        self._memory_held_logged = None       # datetime a tight but not restarted app was last logged
        self._last_app_memory_check = None
        self._app_heap_limit_mb = None        # read from the phone once

    # ── MQTT ────────────────────────────────────────────────────────
    def _setup_mqtt(self):
        # paho-mqtt v2 requires callback_api_version
        try:
            self.mqttc = mqtt.Client(
                callback_api_version=mqtt.CallbackAPIVersion.VERSION1,
                client_id="vw-relay",
                protocol=mqtt.MQTTv311,
            )
        except (TypeError, AttributeError):
            # paho-mqtt v1 fallback
            self.mqttc = mqtt.Client(client_id="vw-relay", protocol=mqtt.MQTTv311)
        if self.mqtt_user:
            self.mqttc.username_pw_set(self.mqtt_user, self.mqtt_pass)
        self.mqttc.on_connect = self._on_mqtt_connect
        self.mqttc.on_message = self._on_mqtt_message
        self.mqttc.will_set(f"{MQTT_TOPIC_PREFIX}/status", "offline", retain=True)
        self.mqttc.connect(self.mqtt_host, self.mqtt_port)
        self.mqttc.loop_start()

    def _on_mqtt_connect(self, client, userdata, flags, rc):
        log.info("MQTT connected (rc=%d)", rc)
        client.subscribe(f"{MQTT_TOPIC_PREFIX}/cmd/#")
        # Subscribe to retained token_relay to restore id_token after restart
        client.subscribe(f"{MQTT_TOPIC_PREFIX}/token_relay")
        client.publish(f"{MQTT_TOPIC_PREFIX}/status", "online", retain=True)

    def _on_mqtt_message(self, client, userdata, msg):
        topic = msg.topic
        payload = msg.payload.decode("utf-8", errors="replace")

        # Handle retained token_relay message — restore id_token on startup
        if topic == f"{MQTT_TOPIC_PREFIX}/token_relay":
            try:
                data = json.loads(payload)
                if "id_token" in data and not self.id_token:
                    self.id_token = data["id_token"]
                    log.info("Restored id_token from retained MQTT message")
                if "access_token" in data:
                    self._store_token_from_header(data["access_token"], "mqtt_retained")
                    log.info("Restored access_token from retained MQTT message")
                if "refresh_token" in data and not self.refresh_token:
                    self.refresh_token = data["refresh_token"]
                    log.info("Restored refresh_token from retained MQTT message (len=%d)", len(data["refresh_token"]))
                if "code_verifier" in data and not self.code_verifier:
                    self.code_verifier = data["code_verifier"]
                    log.info("Restored code_verifier from retained MQTT message (len=%d)", len(data["code_verifier"]))
                if "play_integrity_token" in data and not self.play_integrity_token:
                    self.play_integrity_token = data["play_integrity_token"]
                    log.info("Restored play_integrity_token from retained MQTT message (len=%d)",
                             len(data["play_integrity_token"]))
                if "idp_client_id" in data and not self.idp_client_id:
                    self.idp_client_id = data["idp_client_id"]
                    log.info("Restored idp_client_id from retained MQTT message: %s", self.idp_client_id)
                if "idp_token_url" in data and not self.idp_token_url:
                    self.idp_token_url = data["idp_token_url"]
                    log.info("Restored idp_token_url from retained MQTT message: %s", self.idp_token_url)
            except Exception as e:
                log.debug("Failed to parse retained token_relay: %s", e)
            return

        log.info("MQTT cmd: %s -> %s", topic, payload[:200])

        cmd = topic.replace(f"{MQTT_TOPIC_PREFIX}/cmd/", "")

        if cmd == "get_tokens":
            self._publish_tokens()
        elif cmd == "wake_app":
            threading.Thread(target=self._wake_app, daemon=True).start()
        elif cmd == "force_relaunch":
            threading.Thread(target=self._wake_app_full_restart, daemon=True).start()
        elif cmd == "screencap":
            threading.Thread(target=self._screencap, daemon=True).start()
        elif cmd == "vehicle_status":
            self._api_call("GET", payload)
        elif cmd == "lock":
            threading.Thread(target=self._api_lock, args=(payload, True), daemon=True).start()
        elif cmd == "unlock":
            threading.Thread(target=self._api_lock, args=(payload, False), daemon=True).start()
        elif cmd == "climate_start":
            threading.Thread(target=self._api_climate, args=(payload, True), daemon=True).start()
        elif cmd == "climate_stop":
            threading.Thread(target=self._api_climate, args=(payload, False), daemon=True).start()
        elif cmd == "remote_start":
            threading.Thread(target=self._api_remote_start, args=(payload,), daemon=True).start()
        elif cmd == "remote_start_dry":
            # API dry run — runs Steps 0-4 (challenge, session, captcha, check)
            # but stops BEFORE Step 5 (POST /rst). Safe — does NOT consume a
            # remote start attempt.  Reports whether the API path works.
            threading.Thread(target=self._api_remote_start, args=(payload, True), daemon=True).start()
        elif cmd == "remote_start_stop":
            threading.Thread(target=self._api_remote_start_stop, args=(payload,), daemon=True).start()
        elif cmd == "ui_remote_start":
            # UI-driven remote start — drives the VW app's own buttons
            # Ack immediately so we can tell the command was received
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{payload}/remote_start",
                json.dumps({"status": "command_received", "cmd": "ui_remote_start"}), retain=False)
            threading.Thread(target=self._ui_remote_start_flow,
                             args=(payload, False), daemon=True).start()
        elif cmd == "ui_remote_start_dry":
            # Dry run — navigate to bottom sheet but don't tap Start
            threading.Thread(target=self._ui_remote_start_flow,
                             args=(payload, False, True), daemon=True).start()
        elif cmd == "ui_remote_start_stop":
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{payload}/remote_start",
                json.dumps({"status": "command_received", "cmd": "ui_remote_start_stop"}), retain=False)
            threading.Thread(target=self._ui_remote_start_flow,
                             args=(payload, True), daemon=True).start()
        elif cmd == "get_pairing":
            threading.Thread(target=self._cmd_get_pairing, args=(payload,), daemon=True).start()
        elif cmd == "tap":
            # Direct ADB tap at coordinates.  Payload: "x,y"
            try:
                parts = payload.strip().split(",")
                tx, ty = int(parts[0]), int(parts[1])
                log.info("CMD: ADB tap at (%d,%d)", tx, ty)
                subprocess.run(["adb", "shell", "su", "-c",
                                f"input tap {tx} {ty}"],
                               capture_output=True, timeout=10)
            except Exception as e:
                log.error("CMD: tap failed: %s", e)
        elif cmd == "dump_ui":
            threading.Thread(target=self._dump_ui, daemon=True).start()
        elif cmd == "ui_xml":
            threading.Thread(target=self._cmd_ui_xml, daemon=True).start()
        elif cmd == "dump_storage":
            threading.Thread(target=self._dump_rn_storage, daemon=True).start()
        elif cmd == "switch_vehicle":
            threading.Thread(target=self._switch_vehicle, args=(payload,), daemon=True).start()
        elif cmd == "deep_explore":
            threading.Thread(target=self._deep_data_explore, daemon=True).start()
        elif cmd == "explore_menu":
            threading.Thread(target=self._explore_options_menu, daemon=True).start()
        elif cmd == "update_pif":
            # Payload "force" runs the updater even when no PIF module is active.
            threading.Thread(
                target=self._update_pif,
                kwargs={"force": payload.strip().lower() == "force"},
                daemon=True).start()
        elif cmd == "clear_data":
            threading.Thread(target=self._clear_app_data, daemon=True).start()
        elif cmd == "auto_login":
            threading.Thread(target=self._auto_login, daemon=True).start()
        elif cmd == "refresh_google":
            threading.Thread(target=self._refresh_google_account, daemon=True).start()
        elif cmd == "force_recovery":
            # HA auto-recovery automation calls this when data is stale.
            # Full recovery: force-restart app, reattach Frida, wake for new token.
            log.warning("CMD: force_recovery requested (by HA auto-recovery)")
            self._recovery_attempts_since_success += 1
            def _do_force_recovery():
                self._keepalive_recovering = True
                self.session = None
                self.script = None
                try:
                    self._wake_app_full_restart()
                    time.sleep(30)
                    if self._tokens_are_fresh():
                        log.info("force_recovery: Token flow recovered")
                        self._recovery_attempts_since_success = 0
                        self._consecutive_api_failures = 0
                        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/recovery_result",
                            json.dumps({"status": "success", "action": "force_recovery"}), retain=False)
                    else:
                        log.warning("force_recovery: Still no fresh tokens after restart")
                        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/recovery_result",
                            json.dumps({"status": "failed", "action": "force_recovery",
                                        "recovery_attempts": self._recovery_attempts_since_success}), retain=False)
                finally:
                    self._keepalive_recovering = False
                self._publish_pipeline_health()
            threading.Thread(target=_do_force_recovery, daemon=True).start()
        elif cmd in ("maintenance", "pause", "resume"):
            # v1.61.0: pause/resume are aliases; resume always clears auto-pause
            if cmd == "resume" or (cmd in ("maintenance", "pause") and payload.strip().lower() in ("off", "0", "false", "stop", "disable")):
                self._maintenance.clear()
                was_auto = self._auto_paused
                self._auto_paused = False
                self._auto_pause_notified = False
                self._playstore_recovery_attempted = False
                self._playstore_signin_attempted = False
                log.info("MAINTENANCE: disabled — normal operation resumed%s",
                         " (was auto-paused)" if was_auto else "")
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "off", retain=True)
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/auto_paused", "off", retain=True)
            else:
                self._maintenance.set()
                self._auto_paused = False  # manual pause, not auto
                log.info("MAINTENANCE: enabled — keepalive/auto-login paused (manual)")
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "on", retain=True)
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/auto_paused", "off", retain=True)
        elif cmd == "twofa_code":
            code = payload.strip()
            self._twofa_code = code
            self._twofa_event.set()
            log.info("2FA: verification code received (%d chars) — relaying to phone", len(code))
        elif cmd == "adb_tap":
            # Tap arbitrary coordinates: payload = "x,y" e.g. "360,1439"
            try:
                x, y = payload.strip().split(",")
                log.info("ADB_TAP: Tapping (%s, %s)", x.strip(), y.strip())
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     f"input tap {x.strip()} {y.strip()}"],
                    capture_output=True, timeout=10)
            except Exception as e:
                log.error("ADB_TAP: Failed: %s", e)
        elif cmd == "adb_key":
            # Press key: payload = keyevent name e.g. "BACK", "HOME", "ENTER"
            try:
                log.info("ADB_KEY: Pressing %s", payload.strip())
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     f"input keyevent {payload.strip()}"],
                    capture_output=True, timeout=10)
            except Exception as e:
                log.error("ADB_KEY: Failed: %s", e)
        elif cmd == "adb_text":
            # Type text: payload = text to type
            try:
                log.info("ADB_TEXT: Typing '%s'", payload.strip()[:20])
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     f"input text {payload.strip()}"],
                    capture_output=True, timeout=10)
            except Exception as e:
                log.error("ADB_TEXT: Failed: %s", e)
        elif cmd == "grant_permissions":
            # Pre-grant all permissions to VW app
            try:
                for perm in ["ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
                             "POST_NOTIFICATIONS", "CAMERA"]:
                    subprocess.run(
                        ["adb", "shell", "pm", "grant", VW_PACKAGE,
                         f"android.permission.{perm}"],
                        capture_output=True, timeout=10)
                    log.info("PERM: Granted %s", perm)
            except Exception as e:
                log.error("PERM: Failed: %s", e)
        elif cmd == "phone_diag":
            # Gather system info for diagnostics: module list, props, PIF config
            def _run_diag():
                results = {}
                cmds = {
                    "fingerprint": "getprop ro.build.fingerprint",
                    "vendor_fingerprint": "getprop ro.vendor.build.fingerprint",
                    "bootimage_fingerprint": "getprop ro.bootimage.build.fingerprint",
                    "screen_size": "wm size",
                    "security_patch": "getprop ro.build.version.security_patch",
                    "abilist": "getprop ro.product.cpu.abilist",
                    "abi": "getprop ro.product.cpu.abi",
                    "sdk": "getprop ro.build.version.sdk",
                    "root_method": "test -d /data/adb/ap && echo apatch || (test -d /data/adb/ksu && echo kernelsu || (test -d /data/adb/magisk && echo magisk || echo unknown))",
                    "apatch_version": "cat /data/adb/ap/version 2>/dev/null || echo NOT_FOUND",
                    "magisk_version": "magisk -v",
                    "magisk_versioncode": "magisk -V",
                    "modules": "ls /data/adb/modules/",
                    "module_versions": "for m in /data/adb/modules/*/; do echo \"$(basename $m): $(cat ${m}module.prop 2>/dev/null | grep -E '^version=' | head -1)\"; done",
                    "pif_json": "cat /data/adb/pif.json 2>/dev/null || cat /data/adb/modules/playintegrityfix/pif.json 2>/dev/null || cat /data/adb/modules/playintegrityfix/custom.pif.json 2>/dev/null || echo NOT_FOUND",
                    "pif_prop": "cat /data/adb/pif.prop 2>/dev/null || cat /data/adb/modules/playintegrityfix/pif.prop 2>/dev/null || cat /data/adb/modules/playintegrityfix/custom.pif.prop 2>/dev/null || echo NOT_FOUND",
                    "autopif_config": "ls -la /data/adb/modules/playintegrityfix/autopif* 2>/dev/null; cat /data/adb/modules/playintegrityfix/migrate.sh 2>/dev/null | head -5; ls /data/adb/modules/playintegrityfix/ 2>/dev/null",
                    "tricky_store_target": "cat /data/adb/tricky_store/target.txt 2>/dev/null || echo NOT_FOUND",
                    "tricky_store_security_patch": "cat /data/adb/tricky_store/security_patch.txt 2>/dev/null || echo NOT_FOUND",
                    "tricky_store_keybox_hash": "ls -la /data/adb/tricky_store/keybox.xml 2>/dev/null; cat /data/adb/tricky_store/keybox.xml 2>/dev/null | toybox sha256sum 2>/dev/null || md5sum /data/adb/tricky_store/keybox.xml 2>/dev/null || busybox sha256sum /data/adb/tricky_store/keybox.xml 2>/dev/null || echo HASH_UNAVAILABLE",
                    "denylist": "magisk --denylist ls 2>/dev/null || echo NOT_AVAILABLE",
                    "denylist_status": "magisk --denylist status 2>/dev/null; echo rc=$?",
                    "rezygisk_status": "cat /data/adb/modules/rezygisk/module.prop 2>/dev/null || echo NOT_FOUND",
                    "installed_packages": "pm list packages 2>/dev/null | grep -E 'playintegrity|spic|yasnac|keyattest' || echo NONE_FOUND",
                    # Device identity props (for prop_unify mismatch detection)
                    "product_model": "getprop ro.product.model",
                    "product_device": "getprop ro.product.device",
                    "product_brand": "getprop ro.product.brand",
                    "product_manufacturer": "getprop ro.product.manufacturer",
                    "product_name": "getprop ro.product.name",
                    # Tricky Store / AlwaysStrong PIF config (uses cp workaround for SELinux)
                    "ts_custom_pif": "cp /data/adb/modules/tricky_store/custom.pif.prop /data/local/tmp/_diag_pif.tmp 2>/dev/null && cat /data/local/tmp/_diag_pif.tmp && rm /data/local/tmp/_diag_pif.tmp || echo NOT_FOUND",
                    "ts_pif": "cp /data/adb/modules/tricky_store/pif.prop /data/local/tmp/_diag_pif2.tmp 2>/dev/null && cat /data/local/tmp/_diag_pif2.tmp && rm /data/local/tmp/_diag_pif2.tmp || echo NOT_FOUND",
                    "prop_unify_sh": "test -f /data/adb/modules/tricky_store/prop_unify.sh && echo FOUND || echo NOT_FOUND",
                    "service_d_scripts": "ls /data/adb/service.d/ 2>/dev/null || echo NO_DIR",
                    "resetprop_available": "which resetprop 2>/dev/null || echo NOT_FOUND",
                }
                for key, cmd_str in cmds.items():
                    try:
                        r = subprocess.run(
                            ["adb", "shell", "su", "-c", cmd_str],
                            capture_output=True, text=True, timeout=15)
                        results[key] = r.stdout.strip()[:2000]
                    except Exception as e:
                        results[key] = f"ERROR: {e}"
                log.info("PHONE_DIAG: %s", json.dumps(results, indent=2)[:5000])
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/phone_diag",
                    json.dumps(results))
            threading.Thread(target=_run_diag, daemon=True).start()
        elif cmd == "adb_shell":
            # Run arbitrary ADB shell command and publish result to vw/adb_result
            # Payload = the command to run (via su -c)
            def _run_adb_shell(cmd_str):
                try:
                    r = subprocess.run(
                        ["adb", "shell", "su", "-c", cmd_str],
                        capture_output=True, text=True, timeout=30)
                    result = {"cmd": cmd_str, "stdout": r.stdout.strip()[:4000],
                              "stderr": r.stderr.strip()[:2000], "rc": r.returncode}
                except Exception as e:
                    result = {"cmd": cmd_str, "error": str(e)}
                log.info("ADB_SHELL: %s -> %s", cmd_str[:80], json.dumps(result)[:500])
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/adb_result",
                    json.dumps(result), retain=False)
            if payload.strip():
                threading.Thread(target=_run_adb_shell, args=(payload.strip(),),
                                 daemon=True).start()
        elif cmd == "set_pif":
            # Write a fingerprint to pif.prop and restart DroidGuard.
            # Payload = the full fingerprint string
            # e.g. "motorola/lamu_g/lamu:15/VVTA35.51-137/7eabca:user/release-keys"
            def _set_pif(fp):
                try:
                    # Parse fingerprint into pif.prop fields
                    # Format: brand/product/device:release/id/incremental:type/tags
                    parts = fp.split("/")
                    brand = parts[0]
                    product = parts[1]
                    rest = "/".join(parts[2:])  # device:release/id/incremental:type/tags
                    device_rest = rest.split(":")
                    device = device_rest[0]
                    release = device_rest[1].split("/")[0] if len(device_rest) > 1 else ""
                    build_id = device_rest[1].split("/")[1] if len(device_rest) > 1 and "/" in device_rest[1] else ""
                    incremental = ""
                    build_type = "user"
                    tags = "release-keys"
                    if len(device_rest) > 2:
                        type_tags = device_rest[2]
                        if "/" in type_tags:
                            build_type = type_tags.split("/")[0]
                            tags = type_tags.split("/")[1]
                        else:
                            tags = type_tags
                    # Extract incremental from id field
                    id_parts = device_rest[1].split("/") if len(device_rest) > 1 else []
                    if len(id_parts) >= 3:
                        build_id = id_parts[1]
                        incremental = id_parts[2]
                    elif len(id_parts) >= 2:
                        build_id = id_parts[1]

                    # PIF inject-s uses /data/adb/pif.prop as primary config
                    pif_path = "/data/adb/pif.prop"

                    # Remove any pif.json that might override pif.prop
                    subprocess.run(["adb", "shell", "su", "-c",
                        "rm -f /data/adb/pif.json /data/adb/modules/playintegrityfix/pif.json "
                        "/data/adb/modules/playintegrityfix/custom.pif.json"],
                        capture_output=True, timeout=10)

                    # Build pif.prop lines
                    lines = [
                        f"# Stock device fingerprint - restored by set_pif command",
                        f"# {time.strftime('%Y-%m-%d %H:%M:%S')}",
                        f"PRODUCT={product}",
                        f"DEVICE={device}",
                        f"MANUFACTURER={brand}",
                        f"BRAND={brand}",
                        f"MODEL={device}",
                        f"FINGERPRINT={fp}",
                        f"SECURITY_PATCH=",
                        f"FIRST_API_LEVEL=",
                    ]
                    # Write line-by-line via ADB to avoid shell escaping issues
                    subprocess.run(["adb", "shell", "su", "-c",
                        f"echo '{lines[0]}' > {pif_path}"],
                        capture_output=True, timeout=10)
                    for line in lines[1:]:
                        subprocess.run(["adb", "shell", "su", "-c",
                            f"echo '{line}' >> {pif_path}"],
                            capture_output=True, timeout=10)
                    log.info("SET_PIF: wrote %d lines to %s", len(lines), pif_path)

                    # Verify it was written
                    r2 = subprocess.run(["adb", "shell", "su", "-c", f"cat {pif_path}"],
                        capture_output=True, text=True, timeout=10)
                    log.info("SET_PIF: verify: %s", r2.stdout.strip()[:500])

                    # Kill DroidGuard/GMS to force re-read
                    subprocess.run(["adb", "shell", "su", "-c",
                        "killall com.google.android.gms com.google.android.gms.unstable "
                        "com.google.process.gservices 2>/dev/null"],
                        capture_output=True, timeout=10)
                    log.info("SET_PIF: killed GMS processes")

                    result = {"status": "ok", "fingerprint": fp,
                              "written_to": pif_path, "verify": r2.stdout.strip()[:1000]}
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/set_pif_result",
                        json.dumps(result), retain=False)
                except Exception as e:
                    log.error("SET_PIF: Failed: %s", e)
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/set_pif_result",
                        json.dumps({"status": "error", "error": str(e)}), retain=False)

            if payload.strip():
                log.info("SET_PIF: Setting fingerprint to: %s", payload.strip())
                threading.Thread(target=_set_pif, args=(payload.strip(),),
                                 daemon=True).start()
            else:
                log.warning("SET_PIF: No fingerprint in payload")
        elif cmd == "prop_unify":
            # Unify system props with PIF-spoofed identity to close the
            # device mismatch that causes VW 401s on older/spoofed devices.
            # Payload: empty or "check" = just check mismatch; "run" or "fix" = fix it;
            # "persist" = fix + create boot script (default).
            def _prop_unify(action):
                if action in ("check", "status"):
                    mismatch = self._check_prop_mismatch()
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/prop_unify",
                        json.dumps(mismatch or {"status": "no_pif_config"}),
                        retain=True)
                elif action in ("run", "fix"):
                    self._run_prop_unify(persist=False)
                else:
                    # Default: fix + persist
                    self._run_prop_unify(persist=True)
            action = payload.strip().lower() if payload.strip() else "persist"
            log.info("PROP_UNIFY: Command received (action=%s)", action)
            threading.Thread(target=_prop_unify, args=(action,), daemon=True).start()
        elif cmd == "launch_app":
            # Launch any app by package name (payload = package name)
            pkg = payload.strip()
            if pkg:
                log.info("LAUNCH_APP: Starting %s", pkg)
                try:
                    r = subprocess.run(
                        ["adb", "shell", "monkey", "-p", pkg, "-c",
                         "android.intent.category.LAUNCHER", "1"],
                        capture_output=True, text=True, timeout=15)
                    log.info("LAUNCH_APP: rc=%d out=%s", r.returncode,
                             r.stdout.strip()[:200])
                except Exception as e:
                    log.error("LAUNCH_APP: %s", e)
            else:
                log.warning("LAUNCH_APP: No package name in payload")
        elif cmd == "adb_uixml":
            # Dump uiautomator XML and log interactive elements
            try:
                log.info("UIXML: Running uiautomator dump...")
                dr = subprocess.run(
                    ["adb", "shell", "uiautomator", "dump", "/data/local/tmp/ui.xml"],
                    capture_output=True, text=True, timeout=15)
                log.info("UIXML: dump stdout=%s stderr=%s rc=%d",
                         dr.stdout.strip()[:200], dr.stderr.strip()[:200], dr.returncode)
                time.sleep(2)
                # Check file exists and has size
                ls_r = subprocess.run(
                    ["adb", "shell", "ls", "-la", "/data/local/tmp/ui.xml"],
                    capture_output=True, text=True, timeout=10)
                log.info("UIXML: ls=%s", ls_r.stdout.strip()[:200])
                # Pull file instead of cat (more reliable)
                subprocess.run(
                    ["adb", "pull", "/data/local/tmp/ui.xml", "/tmp/ui.xml"],
                    capture_output=True, timeout=15)
                r_local = None
                try:
                    with open("/tmp/ui.xml", "r") as f:
                        xml_str_local = f.read().strip()
                    log.info("UIXML: pulled file length=%d", len(xml_str_local))
                except Exception:
                    xml_str_local = ""
                r = subprocess.run(
                    ["adb", "shell", "cat", "/data/local/tmp/ui.xml"],
                    capture_output=True, text=True, timeout=15)
                xml_str = r.stdout.strip()
                log.info("UIXML: cat length=%d, pull length=%d", len(xml_str), len(xml_str_local))
                # Prefer pulled file
                if not xml_str and xml_str_local:
                    xml_str = xml_str_local
                if not xml_str:
                    log.error("UIXML: Empty dump")
                else:
                    import xml.etree.ElementTree as ET
                    root = ET.fromstring(xml_str)
                    for node in root.iter():
                        txt = node.get("text", "")
                        rid = node.get("resource-id", "")
                        cls = node.get("class", "")
                        bnds = node.get("bounds", "")
                        click = node.get("clickable", "false")
                        desc = node.get("content-desc", "")
                        # Log elements with text, resource-id, or clickable
                        if txt or rid or click == "true" or desc:
                            short_cls = cls.split(".")[-1] if cls else ""
                            log.info("UIXML: %s id=%s txt='%s' desc='%s' click=%s bounds=%s",
                                     short_cls, rid.split("/")[-1] if rid else "",
                                     txt[:60], desc[:40], click, bnds)
            except Exception as e:
                log.error("UIXML: Failed: %s", e)
        elif cmd == "adb_swipe":
            # Swipe gesture: payload = "x1,y1,x2,y2,duration_ms" e.g. "360,800,360,400,300"
            try:
                parts = payload.strip().split(",")
                x1, y1, x2, y2 = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()
                dur = parts[4].strip() if len(parts) > 4 else "300"
                log.info("ADB_SWIPE: (%s,%s) -> (%s,%s) dur=%sms", x1, y1, x2, y2, dur)
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     f"input swipe {x1} {y1} {x2} {y2} {dur}"],
                    capture_output=True, timeout=10)
            except Exception as e:
                log.error("ADB_SWIPE: Failed: %s", e)
        elif cmd == "adb_shell":
            # Run arbitrary ADB shell command: payload = command string
            # Uses shell=True via 'adb shell <cmd>' so quotes/pipes/redirects work
            try:
                shell_cmd = payload.strip()
                log.info("ADB_SHELL: Running: %s", shell_cmd[:200])
                # Use list-form to avoid host-shell expansion and ADB daemon issues
                # The entire shell_cmd is passed as a single argument to adb shell,
                # so the phone's shell handles pipes/redirects/quoting correctly
                r = subprocess.run(
                    ["adb", "shell", shell_cmd],
                    capture_output=True, text=True, timeout=30)
                result = {
                    "cmd": shell_cmd[:200],
                    "stdout": r.stdout.strip()[:2000],
                    "stderr": r.stderr.strip()[:500],
                    "rc": r.returncode,
                }
                log.info("ADB_SHELL: rc=%d stdout=%s", r.returncode,
                         r.stdout.strip()[:500])
                if r.stderr.strip():
                    log.info("ADB_SHELL: stderr=%s", r.stderr.strip()[:200])
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_shell",
                    json.dumps(result), retain=False)
            except subprocess.TimeoutExpired:
                log.error("ADB_SHELL: Timeout after 30s")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_shell",
                    json.dumps({"error": "timeout", "cmd": shell_cmd[:200]}),
                    retain=False)
            except Exception as e:
                log.error("ADB_SHELL: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_shell",
                    json.dumps({"error": str(e)}), retain=False)
        elif cmd == "adb_exec":
            # Run ADB shell command from base64-encoded payload (avoids shell escaping)
            # payload = JSON {"cmd_b64": "<base64-encoded command>", "su": true/false}
            # When su=true, runs: adb shell su -c "<cmd>" (argument-passing, not stdin)
            # When su=false (default), runs: adb shell <cmd> (argument-passing)
            try:
                data = json.loads(payload)
                import base64
                shell_cmd = base64.b64decode(data["cmd_b64"]).decode("utf-8")
                use_su = data.get("su", False)
                log.info("ADB_EXEC: Running (su=%s): %s", use_su, shell_cmd[:200])
                if use_su:
                    adb_args = ["adb", "shell", "su", "-c", shell_cmd]
                else:
                    adb_args = ["adb", "shell", shell_cmd]
                r = subprocess.run(
                    adb_args,
                    capture_output=True, text=True, timeout=30)
                result = {
                    "cmd": shell_cmd[:200],
                    "stdout": r.stdout.strip()[:2000],
                    "stderr": r.stderr.strip()[:500],
                    "rc": r.returncode,
                    "su": use_su,
                }
                log.info("ADB_EXEC: rc=%d stdout=%s", r.returncode,
                         r.stdout.strip()[:500])
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_exec",
                    json.dumps(result), retain=False)
            except Exception as e:
                log.error("ADB_EXEC: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_exec",
                    json.dumps({"error": str(e)}), retain=False)

        elif cmd == "adb_push":
            # Write file content to phone: payload = JSON {"path": "/path", "content": "..."}
            # Content can be base64-encoded if "encoding": "base64" is set
            try:
                data = json.loads(payload)
                fpath = data["path"]
                content = data["content"]
                encoding = data.get("encoding", "text")
                if encoding == "base64":
                    import base64
                    content = base64.b64decode(content).decode("utf-8")
                log.info("ADB_PUSH: Writing %d bytes to %s", len(content), fpath)
                # Write to temp file locally, then push via adb
                import tempfile
                with tempfile.NamedTemporaryFile(mode='w', suffix='.tmp',
                                                  delete=False) as tf:
                    tf.write(content)
                    tmp_path = tf.name
                # Push to phone
                r = subprocess.run(
                    ["adb", "push", tmp_path, "/sdcard/_relay_tmp"],
                    capture_output=True, text=True, timeout=15)
                os.unlink(tmp_path)
                if r.returncode != 0:
                    raise RuntimeError(f"adb push failed: {r.stderr}")
                # Move to final location with su
                r2 = subprocess.run(
                    f'adb shell su -c "cp /sdcard/_relay_tmp {fpath} && chmod 644 {fpath} && rm /sdcard/_relay_tmp"',
                    capture_output=True, text=True, timeout=15, shell=True)
                result = {
                    "path": fpath,
                    "bytes": len(content),
                    "rc": r2.returncode,
                    "stdout": r2.stdout.strip()[:500],
                    "stderr": r2.stderr.strip()[:500],
                }
                log.info("ADB_PUSH: Done rc=%d path=%s", r2.returncode, fpath)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_push",
                    json.dumps(result), retain=False)
            except Exception as e:
                log.error("ADB_PUSH: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_push",
                    json.dumps({"error": str(e)}), retain=False)
        elif cmd == "download_push":
            # Download a file from URL and push to phone
            # payload = JSON {"url": "https://...", "remote_path": "/sdcard/Download/file.zip"}
            try:
                data = json.loads(payload)
                url = data["url"]
                remote_path = data["remote_path"]
                log.info("DOWNLOAD_PUSH: Downloading %s -> %s", url, remote_path)
                import tempfile
                req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with urlopen(req, timeout=120) as resp:
                    with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as tf:
                        tmp_path = tf.name
                        total = 0
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            tf.write(chunk)
                            total += len(chunk)
                log.info("DOWNLOAD_PUSH: Downloaded %d bytes to %s", total, tmp_path)
                # Stage in /share/ (shared volume, avoids /tmp permission issues)
                import shutil
                share_tmp = "/share/_dl_tmp_" + os.path.basename(remote_path)
                shutil.move(tmp_path, share_tmp)
                tmp_path = share_tmp
                log.info("DOWNLOAD_PUSH: Staged at %s", tmp_path)
                # Push to /data/local/tmp/ on phone (always writable by shell)
                phone_tmp = "/data/local/tmp/_dl_" + os.path.basename(remote_path)
                r = subprocess.run(
                    ["adb", "push", tmp_path, phone_tmp],
                    capture_output=True, text=True, timeout=120)
                log.info("DOWNLOAD_PUSH: adb push rc=%d stdout=%s stderr=%s",
                         r.returncode, r.stdout.strip()[:300], r.stderr.strip()[:300])
                os.unlink(tmp_path)
                if r.returncode != 0:
                    raise RuntimeError(f"adb push failed: stdout={r.stdout.strip()[:200]} stderr={r.stderr.strip()[:200]}")
                # Move to final location via su (handles all paths)
                r2 = subprocess.run(
                    ["adb", "shell", f'su -c \'cp "{phone_tmp}" "{remote_path}" && chmod 644 "{remote_path}" && rm "{phone_tmp}"\''],
                    capture_output=True, text=True, timeout=30)
                result = {
                    "url": url, "remote_path": remote_path,
                    "bytes": total, "rc": r2.returncode,
                    "stdout": r2.stdout.strip()[:500],
                    "stderr": r2.stderr.strip()[:500],
                }
                log.info("DOWNLOAD_PUSH: Done rc=%d path=%s bytes=%d", r2.returncode, remote_path, total)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/download_push",
                    json.dumps(result), retain=False)
            except Exception as e:
                log.error("DOWNLOAD_PUSH: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/download_push",
                    json.dumps({"error": str(e)}), retain=False)

        elif cmd == "container_push":
            # Push a LOCAL file (inside the addon container) to the phone via ADB
            # payload = JSON {"local_path": "/data/stock_boot.img", "remote_path": "/sdcard/Download/stock_boot.img"}
            try:
                data = json.loads(payload)
                local_path = data["local_path"]
                remote_path = data["remote_path"]
                import os as _os
                if not _os.path.exists(local_path):
                    raise FileNotFoundError(f"Local file not found: {local_path}")
                sz = _os.path.getsize(local_path)
                log.info("CONTAINER_PUSH: Pushing %s (%d bytes) -> %s", local_path, sz, remote_path)
                r = subprocess.run(
                    ["adb", "push", local_path, remote_path],
                    capture_output=True, text=True, timeout=120)
                log.info("CONTAINER_PUSH: rc=%d stdout=%s stderr=%s",
                         r.returncode, r.stdout.strip()[:500], r.stderr.strip()[:300])
                result = {
                    "local_path": local_path, "remote_path": remote_path,
                    "size": sz, "rc": r.returncode,
                    "stdout": r.stdout.strip()[:500],
                    "stderr": r.stderr.strip()[:500],
                }
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/container_push",
                    json.dumps(result), retain=False)
            except Exception as e:
                log.error("CONTAINER_PUSH: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/container_push",
                    json.dumps({"error": str(e)}), retain=False)

        elif cmd == "fastboot_cmd":
            # Run a fastboot command: payload = JSON {"args": "boot /share/new-boot.img"}
            # or {"args": "flash boot_a /data/stock_boot.img"}
            # or {"args": "devices"} etc.
            # Used for MTK devices that need 'fastboot boot' (temp boot) for Magisk
            try:
                data = json.loads(payload)
                fb_args = data["args"]
                timeout_s = int(data.get("timeout", 120))
                log.info("FASTBOOT_CMD: Running: fastboot %s (timeout=%ds)", fb_args[:200], timeout_s)
                # Check for fastboot device first
                dev_check = subprocess.run(
                    ["fastboot", "devices"],
                    capture_output=True, text=True, timeout=10)
                log.info("FASTBOOT_CMD: devices=%s", dev_check.stdout.strip()[:200])
                args_list = ["fastboot"] + fb_args.split()
                r = subprocess.run(
                    args_list,
                    capture_output=True, text=True, timeout=timeout_s)
                result = {
                    "args": fb_args[:200],
                    "stdout": r.stdout.strip()[:2000],
                    "stderr": r.stderr.strip()[:1000],
                    "rc": r.returncode,
                    "devices": dev_check.stdout.strip()[:200],
                }
                log.info("FASTBOOT_CMD: rc=%d stdout=%s stderr=%s",
                         r.returncode, r.stdout.strip()[:500], r.stderr.strip()[:300])
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/fastboot_cmd",
                    json.dumps(result), retain=False)
            except subprocess.TimeoutExpired:
                log.error("FASTBOOT_CMD: Timeout after %ds", timeout_s)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/fastboot_cmd",
                    json.dumps({"error": "timeout", "args": fb_args[:200]}),
                    retain=False)
            except Exception as e:
                log.error("FASTBOOT_CMD: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/fastboot_cmd",
                    json.dumps({"error": str(e)}), retain=False)

        elif cmd == "adb_pull":
            # Pull a file from the phone to /share/: payload = JSON {"path": "/phone/path"}
            # Optionally "dest": filename override in /share/
            try:
                data = json.loads(payload)
                phone_path = data["path"]
                basename = data.get("dest", os.path.basename(phone_path))
                local_path = f"/share/{basename}"
                log.info("ADB_PULL: Pulling %s -> %s", phone_path, local_path)
                # Copy to accessible location first, then adb pull
                subprocess.run(
                    f'adb shell su -c "cp {phone_path} /data/local/tmp/_pull_tmp"',
                    capture_output=True, text=True, timeout=15, shell=True)
                subprocess.run(
                    f'adb shell su -c "chmod 644 /data/local/tmp/_pull_tmp"',
                    capture_output=True, text=True, timeout=5, shell=True)
                r = subprocess.run(
                    ["adb", "pull", "/data/local/tmp/_pull_tmp", local_path],
                    capture_output=True, text=True, timeout=30)
                subprocess.run(
                    'adb shell su -c "rm /data/local/tmp/_pull_tmp"',
                    capture_output=True, text=True, timeout=5, shell=True)
                import os as _os
                if _os.path.exists(local_path) and _os.path.getsize(local_path) > 0:
                    sz = _os.path.getsize(local_path)
                    log.info("ADB_PULL: Success, %d bytes", sz)
                    result = {"status": "ok", "path": local_path, "size": sz,
                              "phone_path": phone_path}
                    # If image, create HTML viewer
                    if basename.lower().endswith(('.png', '.jpg', '.jpeg', '.bmp')):
                        import base64
                        ext = basename.rsplit('.', 1)[-1].lower()
                        mime = {'png': 'image/png', 'jpg': 'image/jpeg',
                                'jpeg': 'image/jpeg', 'bmp': 'image/bmp'}.get(ext, 'image/png')
                        with open(local_path, "rb") as f:
                            b64 = base64.b64encode(f.read()).decode()
                        html = (
                            '<!DOCTYPE html><html><head><meta charset="utf-8">'
                            f'<title>{basename}</title>'
                            '<style>body{margin:0;background:#111;display:flex;'
                            'justify-content:center;align-items:flex-start;min-height:100vh}'
                            'img{max-height:100vh;width:auto}</style></head>'
                            f'<body><img src="data:{mime};base64,{b64}"/>'
                            '</body></html>'
                        )
                        html_path = f"/share/{basename}.html"
                        with open(html_path, "w") as f:
                            f.write(html)
                        result["html_path"] = html_path
                        log.info("ADB_PULL: HTML viewer at %s", html_path)
                else:
                    result = {"status": "error", "msg": "File empty or not created",
                              "phone_path": phone_path}
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_pull",
                    json.dumps(result), retain=False)
            except subprocess.TimeoutExpired:
                log.error("ADB_PULL: Timeout pulling %s", phone_path)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_pull",
                    json.dumps({"error": "timeout", "phone_path": phone_path}),
                    retain=False)
            except Exception as e:
                log.error("ADB_PULL: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/adb_pull",
                    json.dumps({"error": str(e)}), retain=False)
        elif cmd == "img_thumb":
            # Resize an image from /share/ and return as base64 JPEG thumbnail
            # payload = JSON {"file": "spic4.png", "width": 200, "quality": 30}
            try:
                data = json.loads(payload)
                filename = data.get("file", "")
                width = int(data.get("width", 200))
                quality = int(data.get("quality", 30))
                src_path = f"/share/{filename}"
                if not os.path.exists(src_path):
                    raise FileNotFoundError(f"{src_path} not found")
                from PIL import Image
                import io
                import base64 as b64mod
                img = Image.open(src_path)
                if img.mode == "RGBA":
                    img = img.convert("RGB")
                orig_w, orig_h = img.size
                ratio = width / orig_w
                new_h = int(orig_h * ratio)
                img = img.resize((width, new_h), Image.LANCZOS)
                buf = io.BytesIO()
                img.save(buf, format="JPEG", quality=quality)
                b64_str = b64mod.b64encode(buf.getvalue()).decode()
                result = {
                    "status": "ok",
                    "file": filename,
                    "orig_size": f"{orig_w}x{orig_h}",
                    "thumb_size": f"{width}x{new_h}",
                    "jpeg_bytes": len(buf.getvalue()),
                    "b64": b64_str,
                }
                # Also save JPEG to /share/ and create HTML viewer
                thumb_name = os.path.splitext(filename)[0] + "_thumb.jpg"
                thumb_path = f"/share/{thumb_name}"
                with open(thumb_path, "wb") as f:
                    f.write(buf.getvalue())
                # Create HTML viewer
                html = f"""<!DOCTYPE html><html><head><title>{thumb_name}</title>
<style>body{{margin:0;background:#111;display:flex;justify-content:center;align-items:center;min-height:100vh}}
img{{max-width:100%;height:auto}}</style></head>
<body><img src="data:image/jpeg;base64,{b64_str}"></body></html>"""
                with open(f"{thumb_path}.html", "w") as f:
                    f.write(html)
                result["saved"] = thumb_name
                log.info("IMG_THUMB: %s %dx%d -> %dx%d (%d bytes JPEG) saved=%s",
                         filename, orig_w, orig_h, width, new_h, len(buf.getvalue()), thumb_name)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/img_thumb",
                    json.dumps(result), retain=False)
            except Exception as e:
                log.error("IMG_THUMB: Failed: %s", e)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/img_thumb",
                    json.dumps({"error": str(e)}), retain=False)

        elif cmd == "ui_find":
            # Find UI elements by text and write results to /share/ui_find.txt
            search = payload.strip() if payload.strip() else ""
            try:
                xml = self._dump_ui_xml()
                if not xml:
                    log.error("UI_FIND: uiautomator dump failed")
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/ui_find",
                                      json.dumps({"error": "dump_failed"}))
                else:
                    import xml.etree.ElementTree as ET
                    import re
                    root = ET.fromstring(xml)
                    results = []
                    for node in root.iter("node"):
                        attrs = node.attrib
                        txt = attrs.get("text", "")
                        desc = attrs.get("content-desc", "")
                        rid = attrs.get("resource-id", "")
                        cls = attrs.get("class", "").split(".")[-1]
                        bnds = attrs.get("bounds", "")
                        click = attrs.get("clickable", "false")
                        # Include if matches search or if no search show all with text
                        if search:
                            if search.lower() in txt.lower() or \
                               search.lower() in desc.lower() or \
                               search.lower() in rid.lower():
                                results.append(f"{cls} txt='{txt}' desc='{desc}' "
                                               f"id={rid.split('/')[-1] if rid else ''} "
                                               f"click={click} bounds={bnds}")
                        elif txt or desc or click == "true":
                            results.append(f"{cls} txt='{txt}' desc='{desc}' "
                                           f"id={rid.split('/')[-1] if rid else ''} "
                                           f"click={click} bounds={bnds}")
                    output = f"UI_FIND: search='{search}', found {len(results)} elements\n"
                    output += "\n".join(results)
                    with open("/share/ui_find.txt", "w") as f:
                        f.write(output)
                    log.info("UI_FIND: search='%s' → %d results, written to /share/ui_find.txt",
                             search, len(results))
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/ui_find",
                                      json.dumps({"count": len(results),
                                                  "results": results[:10]}))
            except Exception as e:
                log.error("UI_FIND: Failed: %s", e)
        elif cmd == "ui_tap":
            # Find UI element by text and tap its center
            search = payload.strip()
            if not search:
                log.error("UI_TAP: No search text provided")
            else:
                try:
                    xml = self._dump_ui_xml()
                    if not xml:
                        log.error("UI_TAP: uiautomator dump failed")
                    else:
                        elems = self._find_ui_elements(xml, text=search)
                        if not elems:
                            # Try content-desc
                            elems = self._find_ui_elements(xml, content_desc=search)
                        if elems:
                            cx, cy, bounds, attrs = elems[0]
                            log.info("UI_TAP: Found '%s' at (%d,%d) bounds=%s — tapping",
                                     search, cx, cy, bounds)
                            subprocess.run(["adb", "shell", "su", "-c",
                                            f"input tap {cx} {cy}"],
                                           capture_output=True, timeout=10)
                            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/ui_tap",
                                              json.dumps({"tapped": True, "x": cx, "y": cy,
                                                          "bounds": bounds,
                                                          "text": attrs.get("text", "")}))
                        else:
                            log.warning("UI_TAP: Element '%s' NOT FOUND", search)
                            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/ui_tap",
                                              json.dumps({"tapped": False,
                                                          "error": "not_found",
                                                          "search": search}))
                except Exception as e:
                    log.error("UI_TAP: Failed: %s", e)
        elif cmd == "app_restart":
            # Restart the VW app on purpose, the way the planned restart
            # does it.  Payloads:
            #   "now"     — restart at the keepalive's next cycle
            #   "status"  — (or nothing) read the app's memory and
            #               publish it on vw/app_memory
            # The restart itself is left to the keepalive thread, which
            # owns the phone's screen.
            sub = payload.strip().lower()
            if sub == "now":
                log.info("APP_RESTART: restart asked for by command")
                self._app_restart_requested = True
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/app_restart",
                    json.dumps({"status": "requested",
                                "at": datetime.now().isoformat(timespec="seconds")}))
                self._recovery_event.set()
            elif sub in ("", "status"):
                threading.Thread(target=self._report_app_memory,
                                 daemon=True).start()
            else:
                log.warning("APP_RESTART: Unknown sub-command: %s", sub)
        elif cmd == "vehicle_swap":
            # Control periodic vehicle swap.  Payloads:
            #   "on"  / "enable"  — enable periodic swap
            #   "off" / "disable" — disable periodic swap
            #   "now"             — swap immediately (one-shot)
            #   "status"          — publish current swap state
            #   "30"  (number)    — set interval in minutes
            sub = payload.strip().lower()
            if sub in ("on", "1", "true", "enable"):
                self._vehicle_swap_enabled = True
                log.info("VEHICLE_SWAP: Enabled (interval=%d min)",
                         self._vehicle_swap_interval)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/vehicle_swap",
                    json.dumps({"status": "enabled",
                                "interval_min": self._vehicle_swap_interval}),
                    retain=True)
            elif sub in ("off", "0", "false", "disable"):
                self._vehicle_swap_enabled = False
                log.info("VEHICLE_SWAP: Disabled")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/vehicle_swap",
                    json.dumps({"status": "disabled"}), retain=True)
            elif sub == "now":
                log.info("VEHICLE_SWAP: Manual swap requested")
                # Force immediate swap by clearing the last-swap time
                self._last_vehicle_swap = None
                self._vehicle_swap_enabled = True
                threading.Thread(
                    target=self._periodic_vehicle_swap,
                    kwargs={"force": True},
                    daemon=True).start()
            elif sub == "status":
                vid_names = {"702b3cc5": "Buzz", "90bf07c5": "Atlas"}
                cur_vid = self._car_on_screen() or (
                    self._swap_vehicle_list[self._swap_vehicle_index]
                    if self._swap_vehicle_list else None)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/vehicle_swap",
                    json.dumps({
                        "status": "enabled" if self._vehicle_swap_enabled else "disabled",
                        "interval_min": self._vehicle_swap_interval,
                        "current_vehicle": cur_vid,
                        "current_name": vid_names.get(cur_vid[:8], cur_vid[:8]) if cur_vid else None,
                        "last_swap": self._last_vehicle_swap.isoformat() if self._last_vehicle_swap else None,
                        "vehicle_list": [v[:8] for v in self._swap_vehicle_list],
                    }),
                    retain=True)
            else:
                # Try to parse as interval in minutes
                try:
                    interval = int(sub)
                    if 5 <= interval <= 240:
                        self._vehicle_swap_interval = interval
                        log.info("VEHICLE_SWAP: Interval set to %d min", interval)
                        self.mqttc.publish(
                            f"{MQTT_TOPIC_PREFIX}/vehicle_swap",
                            json.dumps({"status": "interval_set",
                                        "interval_min": interval}),
                            retain=True)
                    else:
                        log.warning("VEHICLE_SWAP: Interval %d out of "
                                    "range (5-240 min)", interval)
                except ValueError:
                    log.warning("VEHICLE_SWAP: Unknown sub-command: %s", sub)
        else:
            log.warning("Unknown command: %s", cmd)

    def _publish_tokens(self):
        with self._lock:
            data = {
                "global_token": self.global_token[:80] + "..." if self.global_token else None,
                "global_expiry": self.global_expiry.isoformat() if self.global_expiry else None,
                "vehicle_tokens": {
                    vid: {
                        "token": t["token"][:80] + "...",
                        "expiry": t["expiry"].isoformat(),
                        "valid": datetime.now() < t["expiry"],
                    }
                    for vid, t in self.tokens.items()
                },
                "user_id": self.user_id,
                "vehicle_ids": self.vehicle_ids,
                "updated_at": datetime.now().isoformat(),
            }
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/tokens", json.dumps(data), retain=True
        )
        log.info("Published token summary to MQTT")

    # ── Direct API calls using captured tokens ──────────────────────
    def _get_valid_token(self, vehicle_id=None, vehicle_only=False):
        """Get a valid token, preferring vehicle-scoped if available.
        If vehicle_only=True, only return a vehicle-scoped token (required
        for vehicle-specific endpoints like pairing, SPIN, RST).
        VW backend validates tid strictly — cross-vehicle tokens get 403."""
        with self._lock:
            # 1. Exact vehicle match
            if vehicle_id and vehicle_id in self.tokens:
                t = self.tokens[vehicle_id]
                if datetime.now() < t["expiry"]:
                    return t["token"]
            # 2. Any vehicle-scoped token (only if no specific vehicle requested)
            if vehicle_only and not vehicle_id:
                for vid, t in self.tokens.items():
                    if datetime.now() < t["expiry"]:
                        log.info("TOKEN: Using %s-scoped token (any vehicle)", vid[:8])
                        return t["token"]
            # 3. Global token (no tid)
            if not vehicle_only:
                if self.global_token and self.global_expiry and datetime.now() < self.global_expiry:
                    return self.global_token
        return None

    def _populate_device_headers(self, overwrite_seeded=False):
        """Read VW app version and device info from phone via ADB.

        Called once after Frida hooks are installed to seed _app_headers
        with the real device values before the VW app makes any API
        requests (which would let the Frida hook capture them directly).
        Only populates fields that haven't already been captured, unless
        overwrite_seeded=True (used after prop_unify updates ro.product.model)
        and live Frida headers have not been captured yet.
        """
        try:
            if not self._adb_check():
                log.warning("DEVICE_HEADERS: ADB not connected — skipping")
                return

            updates = {}

            # Read VW app version
            r = subprocess.run(
                ["adb", "shell", "dumpsys", "package", VW_PACKAGE],
                capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if line.startswith("versionName="):
                        app_ver = line.split("=", 1)[1].strip()
                        if app_ver:
                            updates["x-app-version"] = app_ver
                        break

            # Read device model
            r = subprocess.run(
                ["adb", "shell", "getprop", "ro.product.model"],
                capture_output=True, text=True, timeout=5)
            model = r.stdout.strip()
            if model:
                updates["x-app-device-model"] = model

            # Read Android SDK version
            r = subprocess.run(
                ["adb", "shell", "getprop", "ro.build.version.sdk"],
                capture_output=True, text=True, timeout=5)
            sdk = r.stdout.strip()
            if sdk:
                updates["x-app-device-os"] = sdk

            if updates:
                with self._lock:
                    frida_keys = getattr(self, "_frida_header_keys", set())
                    # Only set fields not already captured by Frida
                    for k, v in updates.items():
                        if k not in self._app_headers or (overwrite_seeded and k not in frida_keys):
                            self._app_headers[k] = v
                log.info("DEVICE_HEADERS: %s from phone: %s",
                         "Refreshed" if overwrite_seeded else "Seeded",
                         json.dumps(updates, indent=None))
                # Publish to MQTT for visibility
                if self.mqttc:
                    with self._lock:
                        all_hdrs = dict(self._app_headers)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/app_headers",
                        json.dumps(all_hdrs), retain=True)
            else:
                log.warning("DEVICE_HEADERS: Could not read any device info")

        except Exception as e:
            log.warning("DEVICE_HEADERS: Error reading device info: %s", e)

    def _get_api_headers(self):
        """Return VW API headers, preferring live-captured app headers.

        Priority (highest wins):
          1. Live Frida-captured headers (from VW app's actual HTTP requests)
          2. ADB-seeded device headers (read once at startup)
          3. Hardcoded VW_API_HEADERS defaults (last resort)
        """
        with self._lock:
            if self._app_headers:
                headers = dict(VW_API_HEADERS)
                headers.update(self._app_headers)
                return headers
        return dict(VW_API_HEADERS)

    def _api_request(self, method, url, body=None, vid=None, timeout=15, allow_pif_fix=True):
        """Make an API request with auto-retry on auth or server failure.

        Retry strategy (three levels):
          Level 0: If no token available, wait up to 10 minutes for one to
                   appear (checking every 30s). This handles the case where
                   a command arrives during a token outage (e.g. Frida recovery).
                   Publishes a "queued" status so the caller knows to wait.
          Level 1: On 401/403 → wake the VW app for fresh tokens, retry once.
          Level 2: If Level 1 fails → trigger PIF update + reboot, wait for
                   phone to come back and new tokens, retry once more.
        On 5xx: retries once after a short delay.
        Returns (response_body_str, None) on success, (None, error_dict) on failure.
        """
        # ── Level 0: Wait for token if none available ──
        token = self._get_valid_token(vid)
        if not token:
            cmd_name = url.rsplit("/", 2)[-2] if "/" in url else "api"
            log.info("CMD QUEUE: No valid token for %s — queuing, will retry up to 10 min...", cmd_name)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/cmd_status",
                json.dumps({"status": "queued", "cmd": cmd_name, "reason": "waiting_for_token",
                            "max_wait_min": 10}),
            )
            # Wake app to trigger token refresh
            self._wake_app()
            # Poll for token every 30s, up to 10 minutes
            wait_start = time.time()
            max_wait = 600  # 10 minutes
            while time.time() - wait_start < max_wait:
                time.sleep(30)
                token = self._get_valid_token(vid)
                if token:
                    elapsed = int(time.time() - wait_start)
                    log.info("CMD QUEUE: Token available after %ds — executing %s", elapsed, cmd_name)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/cmd_status",
                        json.dumps({"status": "executing", "cmd": cmd_name, "waited_s": elapsed}),
                    )
                    break
                # Periodically re-wake to nudge recovery
                if int(time.time() - wait_start) % 120 == 0:
                    log.info("CMD QUEUE: Still waiting for token (%.0fs)... re-waking app",
                             time.time() - wait_start)
                    self._wake_app()
            if not token:
                log.error("CMD QUEUE: No token after 10 min wait — giving up on %s", cmd_name)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/cmd_status",
                    json.dumps({"status": "failed", "cmd": cmd_name, "reason": "token_timeout_10min"}),
                )
                return None, {"error": "no_valid_token", "msg": "Token expired — no fresh token after 10 min wait"}

        max_retries = 1
        for attempt in range(max_retries + 1):
            token = self._get_valid_token(vid)
            if not token:
                if attempt < max_retries:
                    log.info("No valid token — waking app for refresh...")
                    self._wake_app()
                    time.sleep(30)
                    continue
                # Level 2: PIF fix before giving up
                if allow_pif_fix:
                    log.warning("No valid token after wake — attempting PIF fix + reboot...")
                    result = self._pif_fix_and_retry(method, url, body, vid, timeout)
                    if result is not None:
                        return result
                return None, {"error": "no_valid_token", "msg": "Token expired — no fresh token after retry"}

            headers = {**self._get_api_headers(), "Authorization": f"Bearer {token}"}
            if self.user_id:
                headers["x-user-id"] = self.user_id

            req = Request(url, data=body, method=method, headers=headers)
            try:
                with urlopen(req, timeout=timeout) as resp:
                    return resp.read().decode(), None
            except HTTPError as e:
                err = e.read().decode("utf-8", errors="replace")
                if e.code in (401, 403) and attempt < max_retries:
                    log.warning("API %d on %s — refreshing token and retrying...", e.code, url[:60])
                    self._wake_app(target_vid=vid)
                    time.sleep(30)
                    continue
                if e.code in (401, 403) and allow_pif_fix:
                    # Only escalate to PIF fix if this looks like a PI/token issue,
                    # NOT a legitimate authorization error (wrong vehicle scope, etc.)
                    skip_pif_reasons = [
                        "USER_NOT_AUTHORIZED",
                        "VEHICLE_NOT_FOUND",
                        "SUBSCRIPTION_EXPIRED",
                        "FEATURE_NOT_AVAILABLE",
                        "NOT_AUTHORIZED",
                    ]
                    if any(reason in err for reason in skip_pif_reasons):
                        log.info("API %d is authorization-level (not PI) — skipping PIF fix. Body: %s",
                                 e.code, err[:200])
                        return None, {"error": f"http_{e.code}", "url": url, "body": err[:500],
                                      "code": e.code, "msg": "Authorization error (not PI-related)"}
                    # Level 2: PIF fix for persistent auth failure
                    log.warning("API %d persists after wake — attempting PIF fix + reboot...", e.code)
                    result = self._pif_fix_and_retry(method, url, body, vid, timeout)
                    if result is not None:
                        return result
                    return None, {"error": f"http_{e.code}", "url": url, "body": err[:500],
                                  "code": e.code, "msg": "Auth failed even after PIF fix + reboot"}
                if e.code >= 500 and attempt < max_retries:
                    log.warning("API %d on %s — server error, retrying in 10s...", e.code, url[:60])
                    time.sleep(10)
                    continue
                return None, {"error": f"http_{e.code}", "url": url, "body": err[:500], "code": e.code}
            except Exception as e:
                if attempt < max_retries:
                    log.warning("API exception on %s: %s — retrying...", url[:60], e)
                    time.sleep(5)
                    continue
                return None, {"error": "exception", "msg": str(e)}

        return None, {"error": "max_retries", "msg": "All retry attempts exhausted"}

    def _pif_fix_and_retry(self, method, url, body, vid, timeout):
        """Trigger PIF update + phone reboot, wait for recovery, retry the API call.

        Returns (response_body_str, None) on success, or None on failure.
        """
        cooldown_ok = (
            self._pif_reboot_cooldown is None
            or (datetime.now() - self._pif_reboot_cooldown).total_seconds() > 1800  # 30min cooldown
        )
        if not cooldown_ok:
            log.info("PIF fix skipped — still in reboot cooldown")
            return None

        self._pif_reboot_cooldown = datetime.now()
        self._pif_fix_attempts += 1
        log.info("PIF FIX: Starting PIF update + reboot (attempt #%d)...", self._pif_fix_attempts)

        # Run PIF update synchronously (includes reboot + wait for phone).
        # Skipped on phones with no enabled PIF module (e.g. APatch).
        if not self._update_pif():
            log.info("PIF FIX: No PIF module to update — re-waking the app and retrying instead")

        # Wait for fresh tokens (app needs to relaunch after reboot)
        log.info("PIF FIX: Waiting for fresh tokens after reboot...")
        self._wake_app(target_vid=vid)
        time.sleep(45)

        # Retry the original request (without allowing another PIF fix)
        log.info("PIF FIX: Retrying original %s %s...", method, url[:60])
        result, err = self._api_request(method, url, body=body, vid=vid,
                                         timeout=timeout, allow_pif_fix=False)
        if result is not None:
            log.info("PIF FIX: Retry succeeded!")
            self._pif_fix_attempts = 0
            return (result, None)
        else:
            log.error("PIF FIX: Retry still failed: %s", err)
            return None

    def _api_call(self, method, url_or_vid):
        """Make a direct API call using captured token."""
        vid = url_or_vid.strip()
        if not vid.startswith("http"):
            url = f"{BASE_URL}/rvs/v1/vehicle/{vid}"
        else:
            url = vid

        m = re.search(r"/vehicle/([0-9a-f-]{36})", url)
        vid = m.group(1) if m else None

        result, err = self._api_request(method, url, vid=vid)
        if result is not None:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/response/vehicle_status", result)
            log.info("API call success: %s (%d bytes)", url[:80], len(result))
        else:
            log.error("API call failed: %s", err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error", json.dumps(err))

    # Known vehicle UUID prefixes → TSP mapping
    _VEHICLE_TSP = {
        "90bf07c5": "ATC",  # Atlas (ICE)
        "702b3cc5": "WCT",  # ID. Buzz (EV/MEB)
    }

    def _get_vehicle_tsp(self, vid):
        """Determine Telematics Service Provider for a vehicle.
        ATC = ICE vehicles (Atlas), WCT = EV/MEB vehicles (Buzz).
        Falls back to WCT (EV) for unknown vehicles."""
        prefix = vid[:8].lower()
        tsp = self._VEHICLE_TSP.get(prefix, "WCT")
        log.info("TSP: vehicle %s → %s", vid[:16], tsp)
        return tsp

    def _api_lock(self, vehicle_id, lock=True):
        """Send lock/unlock command with SPIN authentication.

        v1.53.14: Lock/unlock requires a SPIN-authenticated
        carnetVehicleToken — a plain Bearer token returns 403
        USER_NOT_AUTHORIZED on ICE vehicles (Atlas).
        """
        vid = vehicle_id.strip()
        action = "lock" if lock else "unlock"

        # Resolve short vehicle ID to full UUID
        resolved_vid = self._resolve_vehicle_id(vid)
        if resolved_vid != vid:
            log.info("LOCK: Resolved vehicle ID: %s → %s", vid, resolved_vid)
        vid = resolved_vid

        log.info("═══ %s ═══ vehicle=%s", action.upper(), vid[:16])

        # Determine TSP based on vehicle type
        tsp = self._get_vehicle_tsp(vid)

        # Acquire SPIN token
        spin_token, spin_err = self._get_spin_token(vid, tsp=tsp)
        if spin_token is None:
            log.error("%s: SPIN auth failed: %s", action.upper(), spin_err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": f"{action}_spin_failed",
                            **(spin_err or {})}))
            return

        # Send lock/unlock command with carnetVehicleToken
        url = f"{BASE_URL}/lockunlock/v1/vehicle/{vid}"
        body = json.dumps({"lock": lock}).encode()
        log.info("%s: PUT %s (SPIN token, %d chars)",
                 action.upper(), url[-50:], len(spin_token))

        result, err = self._api_request_with_token(
            "PUT", url, body=body, bearer_token=spin_token)
        if result is not None:
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/response/{action}", result)
            log.info("%s success: %s", action.upper(), result[:200])
        else:
            log.error("%s failed: %s", action, err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": f"{action}_failed",
                            "action": action,
                            **(err if isinstance(err, dict) else
                               {"msg": str(err)})}))

    def _get_spin_token(self, vehicle_id, tsp="WCT"):
        """Acquire a SPIN-authenticated carnetVehicleToken for vehicle commands.

        This is the shared SPIN challenge/verify flow used by both climate and
        remote-start.  The VW API accepts regular Bearer tokens for command
        endpoints but silently drops the command unless the token is a
        carnetVehicleToken obtained through this SPIN flow.

        Args:
            vehicle_id: Full vehicle UUID (already resolved).
            tsp: Telematics Service Provider — "WCT" for MEB/EV (ID. Buzz),
                 "ATC" for ICE (Atlas).

        Returns:
            (carnetVehicleToken_str, None) on success,
            (None, error_dict) on failure.
        """
        if not self.vw_spin:
            return None, {"error": "no_spin", "msg": "S-PIN not configured"}
        if not self.user_id:
            return None, {"error": "no_user_id", "msg": "User ID not set"}
        if not self.id_token:
            return None, {"error": "no_id_token", "msg": "No id_token captured yet"}

        # Get an OAuth token for the challenge endpoints
        oauth_token = self._get_valid_token(vehicle_id, vehicle_only=True)
        if not oauth_token:
            oauth_token = self._get_valid_token(vehicle_id, vehicle_only=False)
        if not oauth_token:
            # v1.53.11: Poll for up to 3 minutes instead of a single 30s wait.
            # Global and vehicle tokens refresh on staggered cycles with a
            # ~7-min gap after expiry.  A command arriving during that gap
            # needs patience — the token will appear when the app's internal
            # OIDC refresh completes.
            log.info("SPIN: No token — waking app and polling up to 3 min...")
            self._wake_app(target_vid=vehicle_id)
            poll_deadline = time.time() + 180  # 3 minutes
            while time.time() < poll_deadline:
                time.sleep(30)
                oauth_token = self._get_valid_token(vehicle_id, vehicle_only=True)
                if not oauth_token:
                    oauth_token = self._get_valid_token(vehicle_id, vehicle_only=False)
                if oauth_token:
                    log.info("SPIN: Token arrived after %.0fs wait",
                             180 - (poll_deadline - time.time()))
                    break
            if not oauth_token:
                return None, {"error": "no_valid_token", "msg": "No OAuth token available after 3 min wait"}

        challenge_url = f"{BASE_URL}/ss/v1/user/{self.user_id}/challenge"
        session_url = f"{BASE_URL}/ss/v1/user/{self.user_id}/vehicle/{vehicle_id}/session"

        # ── Step 1: Fetch challenge ──
        log.info("SPIN: Fetching challenge for %s session (vehicle %s)...", tsp, vehicle_id[:16])
        result, err = self._api_request("GET", challenge_url, vid=vehicle_id)
        if result is None:
            log.error("SPIN: Challenge failed: %s", err)
            return None, {"error": "challenge_failed", **(err or {})}

        c_data = json.loads(result)
        challenge = c_data["data"]["challenge"]
        remaining = c_data["data"].get("remainingTries", 999)
        log.info("SPIN: challenge=%s, remainingTries=%d", challenge, remaining)

        if remaining < 3:
            log.warning("SPIN: Only %d tries remaining — aborting", remaining)
            return None, {"error": "spin_low_tries", "remaining": remaining}

        spin_hash = self._compute_spin_hash(challenge)
        log.info("SPIN: spinHash=%s...%s", spin_hash[:16], spin_hash[-8:])

        # ── Step 2: Create session → carnetVehicleToken ──
        session_body = {"idToken": self.id_token, "spinHash": spin_hash, "tsp": tsp}
        log.info("SPIN: Creating %s session (idToken=%d chars)...", tsp, len(self.id_token))
        result, err = self._api_request(
            "POST", session_url, body=json.dumps(session_body).encode(), vid=vehicle_id)

        if result is None:
            log.error("SPIN: %s session failed: %s", tsp, err)
            return None, {"error": "session_failed", **(err or {})}

        session_data = json.loads(result)
        token = session_data.get("data", {}).get("carnetVehicleToken")
        if not token:
            log.error("SPIN: No carnetVehicleToken in response: %s",
                      json.dumps(session_data)[:500])
            return None, {"error": "no_carnet_token",
                          "msg": "Session response missing carnetVehicleToken"}

        log.info("SPIN: Got carnetVehicleToken (%d chars) via %s", len(token), tsp)
        return token, None

    # Cooldown tracking for climate commands — keeps a duplicate of a command
    # the car already took from being sent again.
    # Keyed by (vid, action) so a stop is never blocked by a recent start.
    # The entry is dropped again when the command ends without the car
    # accepting it, so a caller's retry is a real retry.
    _climate_last_sent = {}     # (vid, action) → timestamp of last accepted POST
    _climate_cooldown = 300     # 5 minutes between identical climate commands
    _climate_last_result = {}   # (vid, action) → final result of the last command sent
    _climate_in_flight = set()  # (vid, action) a thread is working on right now
    _climate_lock = threading.Lock()

    # VW answers 403 EV_THRESHOLD_EXCEEDED while it is still processing another
    # request for the same car — typically the temperature change a script
    # sent just before the start.  The command is offered again until VW takes
    # it.  Giving up at once, and blocking the caller's retries for the whole
    # cooldown as this used to, meant the climate never started.
    _CLIMATE_BUSY_RETRY_INTERVAL = 20   # seconds between attempts
    _CLIMATE_BUSY_RETRY_BUDGET = 300    # stop offering the command after this long

    # Statuses VW reports once a command has ended.  Only final results are
    # published to vw/<vid8>/climate; progress goes to vw/<vid8>/climate/progress.
    _CLIMATE_FINAL_STATUSES = ("ACKNOWLEDGED", "COMPLETED")
    # Outcomes VW reports when the car took the command.  A started climate
    # comes back as COMPLETED/SUCCESS; ACCEPTED is the acknowledged form.
    _CLIMATE_OK_OUTCOMES = ("SUCCESS", "ACCEPTED")

    def _climate_final(self, vid, action, status, outcome, ok, record=True, **extra):
        """Publish the one final result of a climate command.

        Every command ends with exactly one message on vw/<vid8>/climate, so a
        Home Assistant script can wait for that message and read `ok`:
        True when the car took the command, False when it did not, None when
        the command was sent but its result could not be followed.

        status / outcome:
          COMPLETED, ACKNOWLEDGED / what VW reported (SUCCESS, ACCEPTED, ...)
          TIMEOUT / ""                      the car did not answer in time
          REJECTED / EV_THRESHOLD_EXCEEDED  VW stayed busy for the whole budget
          FAILED / SPIN_FAILED, HTTP_<code>, ...   the command never went out
          SKIPPED / DUPLICATE               the car took the same command
                                            less than the cooldown ago
          SENT / NO_CORRELATION_ID, ...     sent, result unknown
        """
        payload = {"status": status, "outcome": outcome, "ok": ok,
                   "action": action, **extra}
        if record:
            self._climate_last_result[(vid, action)] = payload
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid[:8]}/climate",
                           json.dumps(payload), retain=False)
        return payload

    def _poll_climate_result(self, vid, action, correlation_id, spin_token,
                             attempts=12, interval=10):
        """Poll VW for the outcome of a climate command and publish it.

        Returns True when the car accepted the command, False otherwise.

        Only the FINAL result is published to vw/<vid8>/climate: the status
        VW reports once the command is ACKNOWLEDGED/COMPLETED, or TIMEOUT when
        polling runs out.  Home Assistant scripts wait on that topic, and an
        MQTT wait there ends on any message unless it is filtered — the
        "pending" and in-progress messages this used to publish on the same
        topic ended those waits within seconds, so a three-attempt retry
        finished in about a minute and reported failure while the command was
        still running.  Progress now goes to vw/<vid8>/climate/progress.
        """
        topic_final = f"{MQTT_TOPIC_PREFIX}/{vid[:8]}/climate"
        topic_progress = f"{topic_final}/progress"
        base = {"action": action, "correlationId": correlation_id}

        log.info("CLIMATE: Polling for result (correlationId=%s)...", correlation_id)
        self.mqttc.publish(topic_progress,
                           json.dumps({"status": "pending", **base}), retain=False)

        poll_url = f"{BASE_URL}/history/v1/vehicle/{vid}/correlationId/{correlation_id}/ro/"
        for attempt in range(attempts):  # 12 x 10s = up to 2 minutes
            time.sleep(interval)
            poll_result, poll_err = self._api_request_with_token(
                "GET", poll_url, bearer_token=spin_token)
            if poll_result is None:
                code = poll_err.get("code", 0) if isinstance(poll_err, dict) else 0
                if code != 404:
                    log.error("CLIMATE poll %d failed: %s", attempt + 1, poll_err)
                continue

            poll_data = json.loads(poll_result)
            status_str = poll_data.get("data", {}).get("responseStatusString", "")
            outcome_str = poll_data.get("data", {}).get("responseOutcomeString", "")
            log.info("CLIMATE poll %d: status=%s outcome=%s",
                     attempt + 1, status_str, outcome_str)
            if status_str in self._CLIMATE_FINAL_STATUSES:
                ok = outcome_str.upper() in self._CLIMATE_OK_OUTCOMES
                self._climate_final(vid, action, status_str, outcome_str, ok,
                                    correlationId=correlation_id, attempt=attempt + 1)
                if ok:
                    log.info("═══ CLIMATE %s SUCCESS (%s) ═══", action.upper(), outcome_str)
                    return True
                log.warning("═══ CLIMATE %s RESULT: %s ═══", action.upper(), outcome_str)
                return False
            self.mqttc.publish(topic_progress,
                               json.dumps({"status": status_str, "outcome": outcome_str,
                                           **base, "attempt": attempt + 1}), retain=False)

        log.warning("CLIMATE: Polling timed out after %d attempts", attempts)
        self._climate_final(vid, action, "TIMEOUT", "", False,
                            correlationId=correlation_id, attempt=attempts)
        return False

    def _api_climate(self, vehicle_id, start=True):
        """Send climate start/stop command with SPIN authentication.

        The VW API requires a SPIN-authenticated carnetVehicleToken for
        climate commands.  Without it, the API returns 200 + correlationId
        but silently does not execute the command on the vehicle.

        Every command ends with one final message on vw/<vid8>/climate (see
        _climate_final), except a duplicate that arrives while the same
        command is still being worked on: that one is dropped, and the running
        command publishes the result.
        """
        vid = vehicle_id.strip()
        action = "start" if start else "stop"

        # Resolve short vehicle ID to full UUID
        resolved_vid = self._resolve_vehicle_id(vid)
        if resolved_vid != vid:
            log.info("CLIMATE: Resolved vehicle ID: %s → %s", vid, resolved_vid)
        vid = resolved_vid

        log.info("═══ CLIMATE %s ═══ vehicle=%s", action.upper(), vid[:16])

        # ── Duplicate check — one command per (vehicle, action) at a time ──
        cooldown_key = (vid, action)
        with self._climate_lock:
            now = time.time()
            last = self._climate_last_sent.get(cooldown_key, 0)
            in_flight = cooldown_key in self._climate_in_flight
            cooling_down = now - last < self._climate_cooldown
            if not in_flight and not cooling_down:
                self._climate_in_flight.add(cooldown_key)

        if in_flight:
            # A second final message here would end a caller's wait for the
            # command that is still running.
            log.warning("CLIMATE: Skipping — the same command is still being worked on")
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "climate_in_progress",
                            "action": action,
                            "message": "The same climate command is still in progress."}))
            return

        if cooling_down:
            remaining = int(self._climate_cooldown - (now - last))
            log.warning("CLIMATE: Skipping — previous command sent %ds ago "
                        "(cooldown %ds, %ds remaining)",
                        int(now - last), self._climate_cooldown, remaining)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "climate_cooldown",
                            "action": action,
                            "remaining_seconds": remaining,
                            "message": f"Previous climate command sent {int(now - last)}s ago. "
                                       f"Try again in {remaining}s."}))
            # The cooldown only stands while the car took the previous
            # command, so tell the caller that instead of leaving it waiting.
            previous = self._climate_last_result.get(cooldown_key) or {}
            self._climate_final(vid, action, "SKIPPED", "DUPLICATE",
                                bool(previous.get("ok")), record=False,
                                age=int(now - last), remaining_seconds=remaining,
                                previous_status=previous.get("status"),
                                previous_outcome=previous.get("outcome"))
            return

        try:
            self._send_climate_command(vid, action, cooldown_key)
        except Exception as e:
            log.error("CLIMATE %s failed unexpectedly: %s", action.upper(), e)
            self._climate_last_sent.pop(cooldown_key, None)
            self._climate_final(vid, action, "FAILED", "EXCEPTION", False)
        finally:
            with self._climate_lock:
                self._climate_in_flight.discard(cooldown_key)

    def _send_climate_command(self, vid, action, cooldown_key):
        """POST one climate command, wait while VW is busy, follow the result."""
        topic_progress = f"{MQTT_TOPIC_PREFIX}/{vid[:8]}/climate/progress"
        interval = self._CLIMATE_BUSY_RETRY_INTERVAL
        budget = self._CLIMATE_BUSY_RETRY_BUDGET

        # ── Acquire SPIN token (EV vehicles use WCT) ──
        spin_token, spin_err = self._get_spin_token(vid, tsp="WCT")
        if spin_token is None:
            log.error("CLIMATE: SPIN auth failed: %s", spin_err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "climate_spin_failed", "action": action, **(spin_err or {})}))
            self._climate_final(vid, action, "FAILED", "SPIN_FAILED", False)
            return

        # ── Send climate command with carnetVehicleToken ──
        url = f"{BASE_URL}/ev/v1/vehicle/{vid}/pretripclimate/{action}"
        started = time.time()
        attempt = 0
        token_renewed = False
        while True:
            attempt += 1
            log.info("CLIMATE: POST %s (using SPIN token, %d chars)", url[-50:], len(spin_token))
            result, err = self._api_request_with_token("POST", url,
                                                         body=b"",
                                                         bearer_token=spin_token)
            if result is not None:
                break

            err_code = err.get("code", 0) if isinstance(err, dict) else 0
            err_body = str(err.get("body", "")) if isinstance(err, dict) else ""
            waited = int(time.time() - started)

            # VW is still processing another request for this car (usually a
            # temperature change sent just before): offer the command again.
            if err_code == 403 and "THRESHOLD_EXCEEDED" in err_body:
                if attempt == 1:
                    log.warning("CLIMATE: VW is busy with another request for this car "
                                "(EV_THRESHOLD_EXCEEDED) — offering the %s again every %ds "
                                "for up to %ds. VW said: %s",
                                action, interval, budget, err_body[:200])
                if waited + interval > budget:
                    log.error("CLIMATE: VW stayed busy for %ds — giving up on this %s",
                              waited, action)
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                        json.dumps({"error": f"climate_{err_code}", "action": action}))
                    self._climate_final(vid, action, "REJECTED", "EV_THRESHOLD_EXCEEDED",
                                        False, attempt=attempt, waited=waited)
                    return
                log.info("CLIMATE: VW still busy after %ds — next attempt in %ds",
                         waited, interval)
                self.mqttc.publish(topic_progress,
                                   json.dumps({"status": "waiting",
                                               "outcome": "EV_THRESHOLD_EXCEEDED",
                                               "action": action, "attempt": attempt,
                                               "waited": waited}), retain=False)
                time.sleep(interval)
                continue

            # A long wait can outlive the SPIN token: fetch one more.
            if err_code == 401 and not token_renewed:
                token_renewed = True
                log.info("CLIMATE: SPIN token no longer accepted — fetching a new one")
                spin_token, spin_err = self._get_spin_token(vid, tsp="WCT")
                if spin_token is None:
                    log.error("CLIMATE: SPIN auth failed: %s", spin_err)
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                        json.dumps({"error": "climate_spin_failed", "action": action,
                                    **(spin_err or {})}))
                    self._climate_final(vid, action, "FAILED", "SPIN_FAILED", False)
                    return
                continue

            log.error("Climate %s failed: %s", action, err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": f"climate_{err_code}", "action": action}))
            self._climate_final(vid, action, "FAILED",
                                f"HTTP_{err_code}" if err_code else "REQUEST_FAILED",
                                False, attempt=attempt)
            return

        # VW took the command.  Mark the cooldown BEFORE polling so that a
        # duplicate arriving later is recognised, and let a stop re-open
        # start (and the reverse).
        self._climate_last_sent[cooldown_key] = time.time()
        self._climate_last_sent.pop((vid, "stop" if action == "start" else "start"), None)

        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/response/climate", result)
        log.info("CLIMATE %s success: %s", action.upper(), result[:200])
        if attempt > 1:
            log.info("CLIMATE: VW took the %s on attempt %d, %ds after the first",
                     action, attempt, int(time.time() - started))

        # Poll for command execution status
        correlation_id = None
        try:
            resp_data = json.loads(result)
            correlation_id = resp_data.get("data", {}).get("correlationId") or resp_data.get("correlationId")
        except Exception as e:
            log.warning("CLIMATE: Could not read the response (command was sent): %s", e)
        if not correlation_id:
            # Nothing to follow: say so instead of leaving the caller waiting.
            self._climate_final(vid, action, "SENT", "NO_CORRELATION_ID", None)
            return

        try:
            accepted = self._poll_climate_result(vid, action, correlation_id, spin_token)
        except Exception as e:
            log.warning("CLIMATE: Polling error (command was sent): %s", e)
            self._climate_final(vid, action, "SENT", "POLLING_FAILED", None,
                                correlationId=correlation_id)
            return
        if not accepted:
            # The car did not take the command (or never answered):
            # let the caller's next attempt through instead of
            # swallowing it for the rest of the cooldown.
            self._climate_last_sent.pop(cooldown_key, None)

    # ── Remote Start (ICE vehicles) ──────────────────────────────────
    @staticmethod
    def _xtea_encrypt_block(v0, v1, key):
        """XTEA encrypt a single 64-bit block (two 32-bit halves).
        key = list of 4 uint32 values. 32 rounds, delta=0x9E3779B9."""
        delta = 0x9E3779B9
        s = 0
        for _ in range(32):
            v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + key[s & 3]))) & 0xFFFFFFFF
            s = (s + delta) & 0xFFFFFFFF
            v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + key[(s >> 11) & 3]))) & 0xFFFFFFFF
        return v0, v1

    @staticmethod
    def _crc8_0x2f(data):
        """CRC-8 with polynomial 0x2F (SAE J1850). Returns inverted CRC byte."""
        table = [0] * 256
        for i in range(256):
            val = i
            for _ in range(8):
                val = ((val << 1) ^ 0x2F) if (val & 0x80) else (val << 1)
                val &= 0xFF
            table[i] = val
        crc = 0xFF
        for b in data:
            crc = table[crc ^ b]
        return (~crc) & 0xFF

    def _resolve_vehicle_id(self, vid):
        """Resolve an MQTT vehicle ID input to the correct full UUID.

        The SpinService URL requires the full 36-char vehicle UUID
        (e.g. 1a2b3c4d-0000-0000-0000-000000000000), but MQTT triggers
        may send a short prefix (1a2b3c4d) or a mismatched UUID.

        Resolution order:
          1. Exact match in self.vehicle_ids (Frida-captured full UUIDs)
          2. Prefix match (first 8 chars) in self.vehicle_ids
          3. Prefix match in self._cached_pairings keys
          4. Return vid unchanged (best effort)
        """
        vid = vid.strip()

        # 1. Exact match
        with self._lock:
            if vid in self.vehicle_ids:
                log.info("VID resolve: exact match → %s", vid)
                return vid

            # 2. Prefix match in vehicle_ids
            short = vid[:8].lower()
            for full_vid in self.vehicle_ids:
                if full_vid.lower().startswith(short):
                    log.info("VID resolve: prefix '%s' → %s (from vehicle_ids)", short, full_vid)
                    return full_vid

        # 3. Prefix match in cached pairings
        for pairing_vid in self._cached_pairings:
            if pairing_vid.lower().startswith(short):
                log.info("VID resolve: prefix '%s' → %s (from cached pairings)", short, pairing_vid)
                return pairing_vid

        log.warning("VID resolve: no match for '%s' — using as-is (vehicle_ids=%s)",
                    vid, [v[:12] for v in self.vehicle_ids])
        return vid

    def _compute_spin_hash(self, challenge):
        """Compute spinHash for VW NA SpinService.

        Correct algorithm (from CarConnectivity-connector-volkswagen-na):
          SHA-512 of "{challenge}.{spin}" as a UTF-8 string, result UPPERCASED.
          The challenge and SPIN are joined as plain text with a dot separator.
        """
        plaintext = f"{challenge}.{self.vw_spin}"
        result = hashlib.sha512(plaintext.encode("utf-8")).hexdigest().upper()
        log.debug("spinHash: SHA512(\"%s.****\") → %s...%s",
                  challenge[:16], result[:16], result[-8:])
        return result

    def _build_encrypted_payload(self, pairing_key_seed_hex, spin_hash,
                                  captcha_index, captcha_value):
        """Build the encryptedPayload for RemoteStartRequest.

        Correct crypto chain (from APK bytecode analysis — XTEA cipher):
          1. Timestamps: [now-4000, now-2000, now] / 1000 → 3x uint32 BE
          2. hashedPin = first 16 hex chars of SPIN hash → 8 bytes
          3. data = ts[0] || ts[1] || hashedPinBytes || ts[2]  (20 bytes)
          4. Append captchaIndex + captchaValue as single bytes (parsed from hex)
          5. CRC-8 (poly 0x2F, inverted) + 0x00 padding → 24 bytes total
          6. XTEA key derivation from pairingKeySeed (16 hex chars)
          7. XTEA-ECB encrypt 3 blocks of 8 bytes
          8. Returns raw encrypted bytes (caller hex-encodes for wire)
        """
        # ── 1. Timestamps ──
        now_ms = int(time.time() * 1000)
        timestamps = [now_ms - 4000, now_ms - 2000, now_ms]
        ts_bytes = [struct.pack(">I", int(ts / 1000) & 0xFFFFFFFF) for ts in timestamps]

        # ── 2. Hashed PIN bytes (first 16 hex chars → 8 bytes) ──
        hashed_pin_bytes = bytes.fromhex(spin_hash[:16])

        # ── 3. Data construction: concat (NOT XOR) ──
        data = ts_bytes[0] + ts_bytes[1] + hashed_pin_bytes + ts_bytes[2]  # 20 bytes

        # ── 4. Captcha values (hex string → single byte each) ──
        data += bytes([int(captcha_index, 16)])   # 21 bytes
        data += bytes([int(captcha_value, 16)])    # 22 bytes

        # ── 5. CRC-8 + padding ──
        crc = self._crc8_0x2f(data)
        data += bytes([crc, 0x00])  # 24 bytes (3 XTEA blocks)

        log.debug("RST plaintext (%d bytes): %s", len(data), data.hex().upper())

        # ── 6. XTEA key derivation from pairingKeySeed ──
        seed_int = int(pairing_key_seed_hex[:16], 16)
        hi = (seed_int >> 32) & 0xFFFFFFFF
        lo = seed_int & 0xFFFFFFFF
        temp_key = [hi, lo, (~hi) & 0xFFFFFFFF, (~lo) & 0xFFFFFFFF]
        new_hi, new_lo = self._xtea_encrypt_block(hi, lo, temp_key)
        final_key = [new_hi, new_lo, 0, 0]

        log.debug("RST XTEA key: [%08X, %08X, %08X, %08X]",
                  final_key[0], final_key[1], final_key[2], final_key[3])

        # ── 7. XTEA-ECB encrypt (3 blocks × 8 bytes) ──
        encrypted = b""
        for i in range(0, len(data), 8):
            v0 = struct.unpack(">I", data[i:i+4])[0]
            v1 = struct.unpack(">I", data[i+4:i+8])[0]
            ev0, ev1 = self._xtea_encrypt_block(v0, v1, final_key)
            encrypted += struct.pack(">I", ev0) + struct.pack(">I", ev1)

        log.info("RST: XTEA encrypted %d bytes → %d bytes", len(data), len(encrypted))
        return encrypted  # raw bytes — caller hex-encodes

    def _sign_with_keystore(self, data_b64, user_id=None):
        """Use Frida RPC to sign data with the phone's Android KeyStore key.
        data_b64: base64-encoded bytes to sign (pairingId UTF-8 + encrypted bytes).
        user_id: if set, use 'Entry {user_id}' as the KeyStore alias."""
        if not self.script:
            log.error("No Frida script loaded — cannot sign")
            return None

        try:
            # First discover the KeyStore alias if we haven't yet
            if not hasattr(self, '_keystore_alias') or self._keystore_alias is None:
                # Try known VW alias pattern: "Entry {userId}"
                if user_id:
                    candidate = f"Entry {user_id}"
                    log.info("Trying VW KeyStore alias: %s", candidate)
                    sign_raw = self.script.exports_sync.sign_with_keystore(data_b64, candidate)
                    if sign_raw:
                        result = json.loads(sign_raw)
                        if "signature" in result:
                            self._keystore_alias = candidate
                            log.info("Using VW KeyStore alias: %s (algo=%s)",
                                     candidate, result.get("algorithm", "?"))
                            return result["signature"]

                aliases_raw = self.script.exports_sync.list_keystore_aliases()
                if aliases_raw is None:
                    log.error("KeyStore: RPC returned None — Frida script may not be attached")
                    return None
                aliases_data = json.loads(aliases_raw)

                # Check if RPC returned an error
                if isinstance(aliases_data, dict) and "error" in aliases_data:
                    log.error("KeyStore alias listing failed: %s", aliases_data["error"])
                    return None

                aliases = aliases_data
                log.info("Android KeyStore aliases: %s", aliases)
                # Look for VW-related aliases
                vw_aliases = [a for a in aliases if any(k in a.lower() for k in ['vw', 'pairing', 'rst', 'remote', 'carnet'])]
                if vw_aliases:
                    self._keystore_alias = vw_aliases[0]
                    log.info("Using VW KeyStore alias: %s", self._keystore_alias)
                elif aliases:
                    # Try each alias — the VW key might have a generic name
                    for alias in aliases:
                        log.info("Trying KeyStore alias: %s", alias)
                        sign_raw = self.script.exports_sync.sign_with_keystore(data_b64, alias)
                        if sign_raw is None:
                            continue
                        result = json.loads(sign_raw)
                        if "signature" in result:
                            self._keystore_alias = alias
                            log.info("Found working KeyStore alias: %s (algo=%s, key=%s)",
                                     alias, result.get("algorithm", "?"), result.get("keyType", "?"))
                            return result["signature"]
                        else:
                            log.debug("KeyStore alias %s failed: %s", alias, result.get("error", "?"))
                    log.error("No working KeyStore alias found")
                    return None
                else:
                    log.error("No KeyStore aliases found (empty list)")
                    return None

            sign_raw = self.script.exports_sync.sign_with_keystore(data_b64, self._keystore_alias)
            if sign_raw is None:
                log.error("KeyStore signing returned None")
                self._keystore_alias = None
                return None
            result = json.loads(sign_raw)
            if "error" in result:
                log.error("KeyStore signing failed: %s", result)
                self._keystore_alias = None  # Reset for rediscovery
                return None
            log.info("KeyStore signed successfully (algo=%s, key=%s)",
                     result.get("algorithm", "?"), result.get("keyType", "?"))
            return result["signature"]
        except Exception as e:
            log.error("Frida RPC signing failed: %s", e)
            return None

    def _get_pairing_data(self, vehicle_id):
        """Get pairing data for a vehicle.
        Checks cache FIRST (to avoid 403 retry cycles that kill Frida),
        then falls back to API if no cache exists."""
        # Check cache first — avoids wake/nav cycle that can kill Frida
        cached = self._get_cached_pairing(vehicle_id, quiet=True)
        if cached:
            log.info("Using cached pairing (avoiding API call)")
            return cached

        url = f"{BASE_URL}/pair/v1/vehicle/{vehicle_id}"
        result, err = self._api_request("GET", url, vid=vehicle_id)
        if result is None:
            log.error("Get pairing failed: %s", err)
            return self._get_cached_pairing(vehicle_id)

        try:
            body = json.loads(result)
            pairings = body.get("data", {}).get("pairings", [])
            log.info("Pairings response for %s: %d pairings found", vehicle_id[:8], len(pairings))
            for i, p in enumerate(pairings):
                log.info("  Pairing[%d]: id=%s status=%s seed=%s appId=%s",
                         i, p.get("pairingId", "?")[:8],
                         p.get("pairingStatus", "?"),
                         "yes" if p.get("pairingKeySeed") else "no",
                         p.get("mobileAppId", "?")[:8])

            # Find our phone's pairing (match by mobileAppId from headers)
            our_app_id = self._get_api_headers().get("x-app-uuid", "")
            # Priority 1: active pairing (status 4) for our app
            for p in pairings:
                if p.get("mobileAppId", "").lower() == our_app_id.lower() and p.get("pairingStatus") == 4:
                    log.info("Found active pairing: pairingId=%s", p["pairingId"])
                    return p
            # Priority 2: any active pairing (status 4)
            for p in pairings:
                if p.get("pairingStatus") == 4:
                    log.warning("Using fallback pairing (not our app): pairingId=%s", p["pairingId"])
                    return p
            # Priority 3: any pairing with a seed key (may be pending)
            for p in pairings:
                if p.get("pairingKeySeed"):
                    log.warning("Using pairing with seed (status=%s): pairingId=%s",
                                p.get("pairingStatus"), p["pairingId"])
                    return p

            log.warning("No active pairing in API for vehicle %s, trying cached", vehicle_id[:8])
            return self._get_cached_pairing(vehicle_id)
        except (json.JSONDecodeError, KeyError) as e:
            log.error("Get pairing parse error: %s", e)
            return self._get_cached_pairing(vehicle_id)

    def _get_cached_pairing(self, vehicle_id, quiet=False):
        """Return cached pairing data captured from Frida traffic.

        quiet: a miss is not an error (VW is asked next)."""
        with self._lock:
            cached = getattr(self, '_cached_pairings', {}).get(vehicle_id)
            if cached:
                log.info("Using cached pairing for %s: id=%s", vehicle_id[:8], cached["pairingId"][:8])
                return cached
        if not quiet:
            log.error("No active pairing found for vehicle %s (API empty, no cache)", vehicle_id)
        return None

    def _cmd_ui_xml(self):
        """Dump uiautomator XML and publish to MQTT for remote debugging."""
        log.info("UI_XML: Dumping uiautomator hierarchy...")
        xml = self._dump_ui_xml()
        if xml:
            # Publish to MQTT - split into chunks if needed (MQTT max ~256KB)
            if len(xml) > 100000:
                # Just publish element summaries
                import xml.etree.ElementTree as ET
                try:
                    root = ET.fromstring(xml)
                    elements = []
                    for node in root.iter("node"):
                        a = node.attrib
                        text = a.get("text", "")
                        desc = a.get("content-desc", "")
                        rid = a.get("resource-id", "")
                        cls = a.get("class", "")
                        bounds = a.get("bounds", "")
                        click = a.get("clickable", "false")
                        if text or desc or click == "true":
                            elements.append({
                                "t": text[:50], "d": desc[:50],
                                "r": rid.split("/")[-1] if "/" in rid else rid,
                                "c": cls.split(".")[-1] if "." in cls else cls,
                                "b": bounds, "k": click
                            })
                    result = json.dumps({"count": len(elements), "elements": elements})
                except Exception as e:
                    result = json.dumps({"error": f"parse failed: {e}", "raw_len": len(xml)})
            else:
                result = xml
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/ui_xml", result, retain=False)
            log.info("UI_XML: Published %d bytes to MQTT", len(result))
            # Also log key clickable elements
            import xml.etree.ElementTree as ET
            try:
                root = ET.fromstring(xml)
                for node in root.iter("node"):
                    a = node.attrib
                    text = a.get("text", "")
                    desc = a.get("content-desc", "")
                    click = a.get("clickable", "false")
                    bounds = a.get("bounds", "")
                    if (text or desc) and click == "true":
                        log.info("UI_XML clickable: text='%s' desc='%s' bounds=%s",
                                 text[:40], desc[:40], bounds)
                    elif text and len(text) > 1:
                        log.info("UI_XML text: '%s' bounds=%s", text[:60], bounds)
            except Exception:
                pass
        else:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/ui_xml",
                json.dumps({"error": "dump_failed"}), retain=False)
            log.warning("UI_XML: uiautomator dump failed")

    def _cmd_get_pairing(self, vehicle_id):
        """Query and publish pairing status for a vehicle."""
        vid = vehicle_id.strip()
        log.info("═══ GET PAIRING ═══ vehicle=%s", vid)
        pairing = self._get_pairing_data(vid)
        if pairing:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/pairing",
                json.dumps(pairing, default=str), retain=False)
            log.info("Pairing data published: %s", json.dumps(pairing, default=str)[:500])
        else:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/pairing",
                json.dumps({"error": "no_pairing_found"}), retain=False)

    def _api_remote_start(self, vehicle_id, dry_run=False):
        """Execute remote start for an ICE vehicle.

        Flow (reverse-engineered from myVW APK):
          1. GET /pair/v1/vehicle/{vid} → get pairingId + pairingKeySeed
          2. GET /ss/v1/user/{uid}/challenge → get SPIN challenge
          3. Compute rstPinHash = SHA512(challenge + "." + spin).hex().upper()
          4. POST /ss/v1/user/{uid}/vehicle/{vid}/operation/remoteStart/check
             body: {"spinHash": rstPinHash} → get roToken
          5. Build encryptedPayload (timestamps + SPIN hash + captcha + CRC + XTEA-ECB)
          6. Sign encryptedPayload via Frida RPC (Android KeyStore ECDSA)
          7. POST /rst/v1/vehicle/{vid}
             body: {pairingId, rstPinHash, encryptedPayload, roToken, dataToSign}
          8. Poll /history/v1/vehicle/{vid}/correlationId/{cid}/ro/ for result

        If dry_run=True, stops after Step 4 and reports results without
        sending the actual remote start command (Step 5).  Safe to call
        — does NOT consume a remote start attempt.
        """
        vid = vehicle_id.strip()

        # Prevent concurrent RST commands
        if not hasattr(self, '_rst_lock'):
            self._rst_lock = threading.Lock()
        if not self._rst_lock.acquire(blocking=False):
            log.warning("RST: Another remote start is already in progress — ignoring")
            return
        try:
            self._api_remote_start_inner(vid, dry_run=dry_run)
        finally:
            self._rst_lock.release()

    def _api_request_with_token(self, method, url, body=None, bearer_token=None, timeout=15):
        """Make an API request with an explicit Bearer token (no auto-lookup).

        Used for RST flow where we need carnetVehicleToken instead of OAuth token.
        Returns (response_body_str, None) on success, (None, error_dict) on failure.
        """
        headers = {**self._get_api_headers(), "Authorization": f"Bearer {bearer_token}"}
        if self.user_id:
            headers["x-user-id"] = self.user_id

        req = Request(url, data=body, method=method, headers=headers)
        try:
            with urlopen(req, timeout=timeout) as resp:
                return resp.read().decode(), None
        except HTTPError as e:
            err = e.read().decode("utf-8", errors="replace")
            return None, {"error": f"http_{e.code}", "url": url, "body": err[:500], "code": e.code}
        except Exception as e:
            return None, {"error": "exception", "msg": str(e)}

    def _api_remote_start_inner(self, vid, dry_run=False):
        """Inner RST logic — 5-step two-challenge flow for ATC/ICE vehicles.

        Flow (from DEV_NOTES_REMOTE_START.md):
          0. Navigate VW app to vehicle → creates server-side captcha
          1. GET challenge1 → compute spinHash1
          2. POST /ss/.../session with {idToken, spinHash, tsp:"ATC"} → carnetVehicleToken
          3. GET challenge2 (challenges are single-use!)
          4. POST /ss/.../climateControl/check with {spinHash} using carnetVehicleToken → roToken
          5. POST /rst/v1/vehicle/{vid} with {roToken} using carnetVehicleToken

        If dry_run=True, stops after Step 4 and publishes diagnostic results.
        """
        mode = "DRY RUN" if dry_run else "REMOTE START"
        log.info("═══ %s ═══ vehicle=%s (raw input)", mode, vid)

        # ── Resolve vehicle ID to full UUID ──
        resolved_vid = self._resolve_vehicle_id(vid)
        if resolved_vid != vid:
            log.info("RST: Resolved vehicle ID: %s → %s", vid, resolved_vid)
        vid = resolved_vid
        log.info("═══ %s ═══ vehicle=%s (resolved)", mode, vid)

        if not self.vw_spin:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "no_spin", "msg": "S-PIN not configured — required for remote start"}))
            return

        if not self.id_token:
            log.info("RST: No id_token — trying direct IDP refresh...")
            if not self._direct_idp_refresh():
                log.info("RST: IDP refresh failed — waking app for full login...")
                self._wake_app(target_vid=vid)
                time.sleep(30)
            if not self.id_token:
                log.error("RST: No id_token available — need app to have logged in")
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                    json.dumps({"error": "no_id_token", "msg": "No OIDC id_token — wake app first"}))
                return

        # ── Check id_token expiration ──
        # The OIDC id_token has a 30-minute lifetime.  The SpinService returns
        # a generic HTTP 500 for expired JWTs instead of a clean 401, so we
        # must ensure freshness before using it.
        try:
            parts = self.id_token.split(".")
            pad = "=" * (4 - len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + pad))
            exp = payload.get("exp", 0)
            ttl = exp - time.time()
            log.info("RST: id_token exp=%d, TTL=%.0fs (%.1f min)", exp, ttl, ttl / 60)
            if ttl < 120:  # expired or expiring within 2 minutes
                log.warning("RST: id_token expired/expiring (TTL=%.0fs) — refreshing...", ttl)
                refreshed = self._direct_idp_refresh()
                if not refreshed:
                    log.info("RST: IDP refresh failed — waking app for fresh login...")
                    self._wake_app(target_vid=vid)
                    time.sleep(30)
                if not self.id_token:
                    log.error("RST: Still no id_token after refresh attempt")
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                        json.dumps({"error": "id_token_expired",
                                    "msg": "Could not refresh expired id_token"}))
                    return
                # Re-check expiration after refresh
                parts2 = self.id_token.split(".")
                pad2 = "=" * (4 - len(parts2[1]) % 4)
                payload2 = json.loads(base64.urlsafe_b64decode(parts2[1] + pad2))
                exp2 = payload2.get("exp", 0)
                ttl2 = exp2 - time.time()
                log.info("RST: Refreshed id_token exp=%d, TTL=%.0fs (%.1f min)",
                         exp2, ttl2, ttl2 / 60)
                if ttl2 < 30:
                    log.error("RST: Refreshed id_token still expired (TTL=%.0fs)", ttl2)
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                        json.dumps({"error": "id_token_still_expired",
                                    "ttl": round(ttl2)}))
                    return
        except Exception as e:
            log.warning("RST: Could not check id_token expiration: %s (proceeding anyway)", e)

        if not self.user_id:
            log.error("RST: No user_id available")
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "no_user_id", "msg": "User ID not set"}))
            return

        # Need OAuth token for challenge endpoints
        oauth_token = self._get_valid_token(vid, vehicle_only=True)
        if not oauth_token:
            oauth_token = self._get_valid_token(vid, vehicle_only=False)
        if not oauth_token:
            log.info("RST: No token — waking app...")
            self._wake_app(target_vid=vid)
            time.sleep(30)
            oauth_token = self._get_valid_token(vid)
            if not oauth_token:
                log.error("RST: Still no token after wake")
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                    json.dumps({"error": "no_valid_token", "msg": "No OAuth token available"}))
                return

        # ── Step 0: Navigate VW app to target vehicle ──
        # The server-side captcha required for /check is created as a side
        # effect of the VW app loading the vehicle dashboard.  We must ensure
        # the app has loaded this vehicle recently.
        log.info("RST Step 0: Navigating VW app to vehicle %s to create captcha...", vid[:16])
        self._switch_vehicle(target_vid=vid)
        time.sleep(15)
        log.info("RST Step 0: Done — proceeding with challenge flow")

        challenge_url = f"{BASE_URL}/ss/v1/user/{self.user_id}/challenge"
        session_url = f"{BASE_URL}/ss/v1/user/{self.user_id}/vehicle/{vid}/session"
        rst_url = f"{BASE_URL}/rst/v1/vehicle/{vid}"

        # ── Step 1: Fetch challenge1 ──
        log.info("RST Step 1: Fetching challenge1 for ATC session...")
        result, err = self._api_request("GET", challenge_url, vid=vid)
        if result is None:
            log.error("RST: Challenge1 failed: %s", err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "challenge1_failed", **err}))
            return

        c1_data = json.loads(result)
        log.info("RST: Full challenge1 response: %s", json.dumps(c1_data)[:1000])
        log.info("RST: challenge1 data keys: %s", list(c1_data.get("data", {}).keys()))
        challenge1 = c1_data["data"]["challenge"]
        remaining = c1_data["data"].get("remainingTries", 999)
        sec_token1 = c1_data["data"].get("securityToken", "")
        log.info("RST: challenge1=%s, remainingTries=%d, securityToken=%s",
                 challenge1, remaining, sec_token1[:40] if sec_token1 else "(none)")

        if remaining < 3:
            log.warning("RST: Only %d SPIN tries remaining — aborting", remaining)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "spin_low_tries", "remaining": remaining}))
            return

        spin_hash1 = self._compute_spin_hash(challenge1)
        log.info("RST: spinHash1=%s...%s (%d chars)",
                 spin_hash1[:16], spin_hash1[-8:], len(spin_hash1))

        # ── Step 2: Create ATC session → carnetVehicleToken ──
        # Body format from CarConnectivity-connector-volkswagen-na:
        #   idToken = OIDC id_token (JWT), spinHash = SHA512("{challenge}.{spin}") UPPER, tsp = "ATC"
        log.info("RST Step 2: Creating ATC session...")
        session_body = {"idToken": self.id_token, "spinHash": spin_hash1, "tsp": "ATC"}
        log.info("RST Step 2: POST %s (idToken=%d chars, spinHash=%s...)",
                 session_url[-40:], len(self.id_token), spin_hash1[:16])
        result, err = self._api_request(
            "POST", session_url, body=json.dumps(session_body).encode(), vid=vid)

        if result is None:
            log.error("RST: ATC session failed: %s", err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "atc_session_failed", **(err or {})}))
            return

        session_data = json.loads(result)
        log.info("RST Step 2 full response: %s", json.dumps(session_data)[:1000])
        log.info("RST Step 2 response keys: %s", list(session_data.get("data", {}).keys()))
        atc_token = session_data.get("data", {}).get("carnetVehicleToken")
        if not atc_token:
            log.error("RST: No carnetVehicleToken in session response: %s",
                      json.dumps(session_data)[:500])
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "no_atc_token", "msg": "Session response missing carnetVehicleToken"}))
            return
        log.info("RST: Got carnetVehicleToken (%d chars)", len(atc_token))

        # ── Step 3: Fetch challenge2 (challenges are single-use!) ──
        log.info("RST Step 3: Fetching challenge2 for climateControl/check...")
        result, err = self._api_request("GET", challenge_url, vid=vid)
        if result is None:
            log.error("RST: Challenge2 failed: %s", err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "challenge2_failed", **(err or {})}))
            return

        c2_data = json.loads(result)
        challenge2 = c2_data["data"]["challenge"]
        log.info("RST: challenge2=%s", challenge2)

        spin_hash_check = self._compute_spin_hash(challenge2)
        log.info("RST: spinHash2=%s...%s (%d chars)",
                 spin_hash_check[:16], spin_hash_check[-8:], len(spin_hash_check))

        # ── Step 4: SPIN check → roToken ──
        # POST /climateControl/check with {spinHash} using carnetVehicleToken as Bearer
        # (per CarConnectivity-connector-volkswagen-na flow)
        check_url = f"{BASE_URL}/ss/v1/user/{self.user_id}/vehicle/{vid}/operation/climateControl/check"
        check_body = json.dumps({"spinHash": spin_hash_check}).encode()
        ro_token = None
        captcha_index = "0"
        captcha_value = "0"

        log.info("RST Step 4: POST climateControl/check (ATC bearer)...")
        result, err = self._api_request_with_token("POST", check_url,
                                                    body=check_body,
                                                    bearer_token=atc_token)
        if result is not None:
            check_data = json.loads(result)
            log.info("RST Step 4 response: %s", json.dumps(check_data)[:500])
            ro_token = check_data.get("data", {}).get("roToken", "")
            captcha_index = check_data.get("data", {}).get("captchaIndex", "0")
            captcha_value = check_data.get("data", {}).get("captchaValue", "0")
            if ro_token:
                log.info("RST: Got roToken (%d chars), captchaIndex=%s, captchaValue=%s",
                         len(ro_token), captcha_index, captcha_value)
            else:
                log.warning("RST: climateControl/check returned 200 but no roToken: %s",
                            json.dumps(check_data)[:300])
        else:
            log.warning("RST: climateControl/check failed: %s", err)

        if not ro_token:
            if dry_run:
                log.info("═══ DRY RUN COMPLETE ═══ No roToken obtained — API may be blocked by maintenance")
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                    json.dumps({
                        "dry_run": True,
                        "status": "no_roToken",
                        "msg": "Steps 0-4 completed but no roToken — API may be blocked by maintenance",
                        "has_atc_token": bool(atc_token),
                    }), retain=False)
                return
            # Proceed anyway with empty roToken — the server response will
            # tell us whether it's truly required or not.
            log.warning("RST: No roToken obtained — proceeding with empty roToken to test server response...")
            ro_token = ""

        if dry_run:
            log.info("═══ DRY RUN COMPLETE ═══ Got roToken (%d chars) — API path works!", len(ro_token))
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                json.dumps({
                    "dry_run": True,
                    "status": "ready",
                    "msg": "Steps 0-4 succeeded — roToken obtained. API path works. Safe to run full remote_start.",
                    "has_atc_token": True,
                    "has_ro_token": True,
                    "ro_token_len": len(ro_token),
                }), retain=False)
            return

        # ── Step 5: POST /rst/v1/vehicle/{vid} ──
        # MUST use carnetVehicleToken as Bearer
        # CarConnectivity reference sends ONLY {"roToken": ro_token} — no
        # pairing crypto.  Adding pairingId / rstSpinHash / encryptedPayload /
        # encryptedPayloadSignature causes PAIRING_ERROR_ON_REMOTE_START.
        log.info("RST Step 5: Building RST body (roToken only — matches CarConnectivity)...")

        rst_payload = {"roToken": ro_token}

        log.info("RST Step 5: Sending remote start command...")
        rst_body = json.dumps(rst_payload).encode()
        log.info("RST: POST body keys=%s size=%d bytes", list(rst_payload.keys()), len(rst_body))

        result, err = self._api_request_with_token("POST", rst_url,
                                                    body=rst_body,
                                                    bearer_token=atc_token,
                                                    timeout=30)
        if result is None:
            log.error("Remote start POST failed: %s", err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "rst_post_failed", **err}))
            return

        rst_data = json.loads(result)
        log.info("RST: POST response: %s", json.dumps(rst_data)[:500])

        # Extract correlationId for polling
        correlation_id = rst_data.get("data", {}).get("correlationId")
        if not correlation_id:
            # Some responses have correlationId at top level
            correlation_id = rst_data.get("correlationId")
        if not correlation_id:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                json.dumps(rst_data), retain=False)
            log.info("RST: No correlationId in response — published raw result")
            return

        # ── Step 6: Poll for result ──
        log.info("RST Step 6: Polling for result (correlationId=%s)...", correlation_id)
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
            json.dumps({"status": "pending", "correlationId": correlation_id}), retain=False)

        poll_url = f"{BASE_URL}/history/v1/vehicle/{vid}/correlationId/{correlation_id}/ro/"
        for attempt in range(12):  # Poll up to 2 minutes
            time.sleep(10)
            # Use carnetVehicleToken for polling too
            poll_result, poll_err = self._api_request_with_token("GET", poll_url,
                                                                  bearer_token=atc_token)
            if poll_result is not None:
                poll_data = json.loads(poll_result)
                status_str = poll_data.get("data", {}).get("responseStatusString", "")
                outcome_str = poll_data.get("data", {}).get("responseOutcomeString", "")
                telem_code = poll_data.get("data", {}).get("telematicsResponseCode", "")
                telem_value = poll_data.get("data", {}).get("telematicsResponseValue", "")

                log.info("RST poll %d: status=%s outcome=%s telem=%s/%s",
                         attempt + 1, status_str, outcome_str, telem_code, telem_value)

                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                    json.dumps({
                        "status": status_str,
                        "outcome": outcome_str,
                        "telematicsCode": telem_code,
                        "telematicsValue": telem_value,
                        "correlationId": correlation_id,
                        "attempt": attempt + 1,
                    }), retain=False)

                # Terminal states: ACKNOWLEDGED or COMPLETED
                if status_str in ("ACKNOWLEDGED", "COMPLETED"):
                    if outcome_str == "ACCEPTED" or (status_str == "ACKNOWLEDGED" and outcome_str == "ACCEPTED"):
                        log.info("═══ REMOTE START SUCCESS ═══")
                        return
                    elif outcome_str in ("REJECTED", "FAILURE"):
                        log.warning("═══ REMOTE START FAILED: %s (%s) — %s ═══",
                                    outcome_str, telem_code, telem_value)
                        return
            else:
                code = poll_err.get("code", 0) if isinstance(poll_err, dict) else 0
                if code == 404:
                    log.debug("RST poll %d: not ready yet (404)", attempt + 1)
                else:
                    log.error("RST poll %d failed: %s", attempt + 1, poll_err)

        log.warning("RST: Polling timed out after %d attempts", 12)
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
            json.dumps({"status": "timeout", "correlationId": correlation_id}), retain=False)

    def _api_remote_start_stop(self, vehicle_id):
        """Stop a running remote start. Needs ATC carnetVehicleToken as Bearer.

        Flow: challenge → ATC session → DELETE /rst/v1/vehicle/{vid}
        No roToken needed for stop — just the carnetVehicleToken.
        """
        vid = self._resolve_vehicle_id(vehicle_id.strip())
        log.info("═══ REMOTE STOP ═══ vehicle=%s", vid)

        if not self.vw_spin:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "no_spin", "msg": "S-PIN not configured"}))
            return

        if not self.id_token:
            log.info("RST STOP: No id_token — trying direct IDP refresh...")
            self._direct_idp_refresh()
        if not self.id_token or not self.user_id:
            log.error("RST STOP: Missing id_token or user_id")
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "no_id_token", "msg": "No id_token/user_id — wake app first"}))
            return

        # Get ATC carnetVehicleToken via challenge + session
        challenge_url = f"{BASE_URL}/ss/v1/user/{self.user_id}/challenge"
        session_url = f"{BASE_URL}/ss/v1/user/{self.user_id}/vehicle/{vid}/session"

        result, err = self._api_request("GET", challenge_url, vid=vid)
        if result is None:
            log.error("RST STOP: Challenge failed: %s", err)
            return

        c_data = json.loads(result)
        challenge = c_data["data"]["challenge"]
        spin_hash = self._compute_spin_hash(challenge)

        session_body = json.dumps({
            "idToken": self.id_token,
            "spinHash": spin_hash,
            "tsp": "ATC"
        }).encode()
        result, err = self._api_request("POST", session_url, body=session_body, vid=vid)

        # Fallback: try raw tspPin if spinHash gets 500
        if result is None and err and err.get("code") == 500:
            log.warning("RST STOP: spinHash session failed (500) — "
                        "trying tspPin format...")
            session_body_raw = json.dumps({
                "idToken": self.id_token,
                "tspPin": self.vw_spin,
                "tsp": "ATC"
            }).encode()
            result, err = self._api_request(
                "POST", session_url, body=session_body_raw, vid=vid)

        if result is None:
            log.error("RST STOP: ATC session failed: %s", err)
            return

        atc_token = json.loads(result).get("data", {}).get("carnetVehicleToken")
        if not atc_token:
            log.error("RST STOP: No carnetVehicleToken in session response")
            return

        # DELETE with carnetVehicleToken as Bearer — no body needed
        rst_url = f"{BASE_URL}/rst/v1/vehicle/{vid}"
        result, err = self._api_request_with_token("DELETE", rst_url,
                                                    bearer_token=atc_token, timeout=30)
        if result is not None:
            log.info("═══ REMOTE STOP SUCCESS ═══ %s", result[:200])
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                json.dumps({"status": "stopped"}), retain=False)
        else:
            log.error("RST stop failed: %s", err)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "rst_stop_failed", **err}))

    def _read_result_text(self, xml_str):
        """Read the result/status text from the VW app UI after a remote start.

        Looks for snackbar messages, dialog text, status labels, or toast-like
        elements that indicate success or failure.
        Returns the text string, or empty string if nothing found.
        """
        if not xml_str:
            return ""

        # Look for common VW app result indicators
        result_text = ""

        # 1. Snackbar / toast text (usually a TextView near bottom of screen)
        for search in [
            {"resource_id": "snackbar_text"},
            {"resource_id": "snackbar_action"},
            {"resource_id": "design_snackbar"},
            {"resource_id": "status_text"},
            {"resource_id": "message_text"},
            {"resource_id": "errorText"},
            {"resource_id": "infoText"},
        ]:
            elems = self._find_ui_elements(xml_str, **search)
            if elems:
                txt = elems[0][3].get("text", "").strip()
                if txt:
                    log.info("UI_RST_RESULT: Found via %s: '%s'", search, txt)
                    return txt

        # 2. Look for key phrases in any TextView
        import xml.etree.ElementTree as ET
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            return ""

        indicators = ["remote start", "unavailable", "not possible", "started",
                       "stopped", "engine", "fuel", "error", "success",
                       "request sent", "request received", "please wait",
                       "check vehicle", "try again"]
        for node in root.iter("node"):
            txt = node.attrib.get("text", "").strip()
            if txt and len(txt) > 5:
                if any(kw in txt.lower() for kw in indicators):
                    log.info("UI_RST_RESULT: Found indicator text: '%s'", txt)
                    if not result_text or len(txt) > len(result_text):
                        result_text = txt

        return result_text

    # ── UI-driven remote start (drives the VW app's own buttons) ────
    def _ui_remote_start_flow(self, vehicle_id, stop=False,
                               dry_run=False):
        """Automate remote start/stop by driving the VW app's UI.

        This bypasses the captcha/API issues entirely by using the app's own
        "Remote start" button, which handles captcha creation internally.

        Flow:
          1. Navigate to the target vehicle dashboard
          2. Dismiss any system dialogs
          3. Tap "Remote start" → bottom sheet appears
          4. Tap "Start" (or "Stop" if stop=True)
          5. Handle device pairing dialog if it appears
          6. Wait for confirmation

        If dry_run=True, stops after step 3 (verifies bottom sheet opens
        without tapping Start — does not consume a remote start attempt).

        Returns True if the flow completed, False on failure.
        """
        vid = vehicle_id
        action = "Stop" if stop else "Start"

        # Prevent concurrent UI remote start flows — each one drives
        # the phone's UI and they'd collide if overlapping.
        if not hasattr(self, '_ui_rst_lock'):
            self._ui_rst_lock = threading.Lock()
        if not self._ui_rst_lock.acquire(blocking=False):
            log.warning("UI_RST: Another UI remote start flow is "
                        "already running — ignoring duplicate")
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                json.dumps({"status": "blocked",
                            "reason": "another_flow_running"}), retain=False)
            return False
        try:
            return self._ui_remote_start_flow_inner(
                vid, stop, dry_run, action)
        finally:
            self._ui_rst_lock.release()

    def _ui_remote_start_flow_inner(self, vid, stop, dry_run, action):
        """Inner implementation (called under _ui_rst_lock)."""
        log.info("═══ UI REMOTE %s ═══ vehicle=%s", action.upper(), vid)

        # ── Pre-flight: just check ADB is connected ──
        # UI remote start drives the app's own buttons via uiautomator —
        # it does NOT need OAuth tokens.  The app handles its own auth.
        # We only need the phone to be reachable over ADB.
        if not self._adb_check():
            log.error("UI_RST: ADB not connected — cannot drive app UI")
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                json.dumps({"status": "failed", "reason": "adb_not_connected"}), retain=False)
            return False

        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
            json.dumps({"status": f"ui_{action.lower()}_initiated"}), retain=False)

        # ── SUPPRESS KEEPALIVE during UI remote start ──
        # The keepalive thread can force-kill the VW app mid-flow if it
        # hasn't seen a fresh token.  Set maintenance mode to prevent that.
        self._maintenance.set()
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "on", retain=True)
        log.info("UI_RST: Maintenance mode ON (keepalive suppressed)")

        try:
            # Step 0: Wake screen + keep it on + clear Media Storage crashes
            self._wake_screen()
            subprocess.run(
                ["adb", "shell", "su", "-c",
                 "svc power stayon usb"],
                capture_output=True, timeout=10)
            subprocess.run(
                ["adb", "shell", "su", "-c",
                 "settings put system screen_off_timeout 300000"],
                capture_output=True, timeout=10)
            # Dismiss keyguard (lock screen) if present
            subprocess.run(
                ["adb", "shell", "su", "-c",
                 "wm dismiss-keyguard"],
                capture_output=True, timeout=10)
            # Clear Media Storage crash state permanently (user-requested)
            try:
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "pm clear com.android.providers.media"],
                    capture_output=True, timeout=15)
                log.info("UI_RST: Cleared Media Storage data/cache")
            except Exception as e:
                log.warning("UI_RST: pm clear Media Storage failed: %s", e)
            # Dismiss any crash/system dialogs
            try:
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS"],
                    capture_output=True, timeout=10)
            except subprocess.TimeoutExpired:
                log.warning("UI_RST: CLOSE_SYSTEM_DIALOGS timed out "
                            "(non-critical)")
            time.sleep(1)

            # Step 1: Force-stop and cold-launch VW app.
            # Using am start on an already-running instance keeps the old
            # scroll position and vehicle, causing the toolbar to stay
            # collapsed (vehicle name invisible) and wrong vehicle showing.
            # A cold launch ensures a clean state with toolbar expanded.
            log.info("UI_RST: Force-stopping VW app for clean launch...")
            self._wake_screen()
            subprocess.run(
                ["adb", "shell", "am", "force-stop", VW_PACKAGE],
                capture_output=True, timeout=10)
            time.sleep(2)

            log.info("UI_RST: Cold-launching VW app...")
            am_result = subprocess.run(
                ["adb", "shell", "am", "start", "-W", "-n",
                 f"{VW_PACKAGE}/com.vw.myVW.activities.MainActivity"],
                capture_output=True, timeout=30, text=True)
            log.info("UI_RST: am start MainActivity: rc=%d stdout=%s",
                     am_result.returncode,
                     (am_result.stdout or "")[:200])
            time.sleep(8)  # Extra time for cold start + React Native init

            # Check foreground — MUST be VW app
            self._wake_screen()
            vw_in_fg = False
            for fg_try in range(4):
                fg_garage = self._get_foreground_activity()
                log.info("UI_RST: After launch, foreground: %s",
                         (fg_garage or "?")[:80])
                if fg_garage and VW_PACKAGE in fg_garage:
                    vw_in_fg = True
                    break
                log.warning("UI_RST: VW app NOT in foreground (attempt "
                            "%d/4) — relaunching...", fg_try + 1)
                subprocess.run(
                    ["adb", "shell", "am", "start", "-W", "-n",
                     f"{VW_PACKAGE}/com.vw.myVW.activities.MainActivity"],
                    capture_output=True, timeout=30, text=True)
                time.sleep(3)
                self._wake_screen()

            if not vw_in_fg:
                # Last resort: force-stop competing app and try once more
                log.warning("UI_RST: VW app still not in foreground "
                            "after 4 tries — force-stopping competing "
                            "app and retrying")
                fg_final = self._get_foreground_activity() or ""
                if "/" in fg_final:
                    competing_pkg = fg_final.split("/")[0].strip()
                    if competing_pkg and "." in competing_pkg:
                        subprocess.run(
                            ["adb", "shell", "am", "force-stop",
                             competing_pkg],
                            capture_output=True, timeout=10)
                        time.sleep(1)
                subprocess.run(
                    ["adb", "shell", "am", "start", "-W", "-n",
                     f"{VW_PACKAGE}/com.vw.myVW.activities.MainActivity"],
                    capture_output=True, timeout=30, text=True)
                time.sleep(5)
                fg_garage = self._get_foreground_activity()
                if fg_garage and VW_PACKAGE in fg_garage:
                    vw_in_fg = True
                    log.info("UI_RST: VW app now in foreground after "
                             "force-stop of competing app")
                else:
                    log.error("UI_RST: CANNOT bring VW app to "
                              "foreground — aborting remote start")
                    return {"status": "error",
                            "message": "VW app failed to come to "
                                       "foreground"}

            self._dismiss_system_dialogs()
            self._dismiss_vw_alert_dialogs()

            # Wait for dashboard to fully render
            time.sleep(8)

            # ── EXPAND COLLAPSED TOOLBAR ──
            # The VW app's CollapsingToolbarLayout starts collapsed
            # even after a cold launch.  Scroll up (swipe down on
            # screen) to fully expand it — this reveals both the
            # vehicleNameTextView and the command buttons (Remote
            # start, Climate, Lock) that are hidden when collapsed.
            log.info("UI_RST: Expanding toolbar after cold launch...")
            for _swipe in range(3):
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "input swipe 540 400 540 1200 400"],
                    capture_output=True, timeout=10)
                time.sleep(1)
            time.sleep(2)

            # v1.53.17: Dismiss PIN entry dialog if present on cold
            # launch.  The VW app sometimes shows a 'Enter PIN'
            # bottom sheet that covers the entire dashboard.
            cold_xml = self._dump_ui_xml()
            if cold_xml and self._dismiss_pin_dialog(cold_xml):
                log.info("UI_RST: PIN dialog dismissed after cold "
                         "launch — re-expanding toolbar")
                for _swipe in range(3):
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         "input swipe 540 400 540 1200 400"],
                        capture_output=True, timeout=10)
                    time.sleep(1)
                time.sleep(2)

            # ── VEHICLE VERIFICATION (v1.52.2 strategy) ──
            # 1. Check if we're already on Atlas (lucky path)
            # 2. If wrong vehicle or unknown, use ForcedGarageActivity
            #    (most reliable) as PRIMARY strategy
            # 3. Fall back to swipes and menu switch if needed
            # 4. Use ICE-specific verification even when header missing
            correct_vehicle = False
            wrong_vehicle_count = 0

            for vv_attempt in range(8):
                vv_xml = self._dump_ui_xml()
                if not vv_xml:
                    log.warning("UI_RST: Vehicle verify — no XML "
                                "(attempt %d)", vv_attempt)
                    time.sleep(3)
                    continue

                # v1.53.17: Check for and dismiss PIN dialog on
                # every attempt — it blocks all dashboard elements
                if self._dismiss_pin_dialog(vv_xml):
                    log.info("UI_RST: PIN dialog dismissed during "
                             "vehicle verify (attempt %d) — "
                             "re-dumping XML", vv_attempt)
                    time.sleep(2)
                    vv_xml = self._dump_ui_xml()
                    if not vv_xml:
                        time.sleep(3)
                        continue

                # Log all dashboard elements for diagnostics
                if vv_attempt == 0:
                    self._log_dashboard_buttons(vv_xml)

                # Check if we're on the Garage screen instead of dashboard
                garage_title = self._find_ui_elements(vv_xml, text="Garage")
                if garage_title:
                    log.info("UI_RST: On Garage screen — tapping Atlas "
                             "card (attempt %d)", vv_attempt)
                    self._tap_atlas_in_garage(vv_xml, "screen")
                    time.sleep(10)
                    continue

                # Check vehicleNameTextView
                vv_name_elems = self._find_ui_elements(
                    vv_xml, resource_id="vehicleNameTextView")

                if vv_name_elems:
                    vv_name = vv_name_elems[0][3].get("text", "")
                    # Use ICE-specific verification too
                    is_atlas, confidence = self._verify_atlas_dashboard(vv_xml)

                    if is_atlas:
                        log.info("UI_RST: Atlas dashboard VERIFIED — "
                                 "'%s' confidence=%s (attempt %d)",
                                 vv_name, confidence, vv_attempt)
                        correct_vehicle = True
                        break

                    if "atlas" in vv_name.lower() and not is_atlas:
                        # Header says Atlas but body has EV content
                        log.warning("UI_RST: Header says '%s' but "
                                    "body content is EV (confidence=%s)"
                                    " — dashboard NOT actually Atlas",
                                    vv_name, confidence)

                    # v1.53.16: Only count as 'wrong vehicle'
                    # when we have definitive evidence (EV content
                    # or header says Buzz).  Empty name + no
                    # indicators = 'can't tell', not 'wrong'.
                    is_definitive_wrong = (
                        confidence != "inconclusive" or
                        (vv_name and "atlas" not in vv_name.lower()))
                    if is_definitive_wrong:
                        wrong_vehicle_count += 1
                    log.warning("UI_RST: %s: '%s' "
                                "(confidence=%s, attempt %d)",
                                "WRONG VEHICLE" if is_definitive_wrong
                                else "VEHICLE UNKNOWN (Compose UI?)",
                                vv_name, confidence, vv_attempt)

                    # ── VEHICLE SWITCH STRATEGIES (v1.52.2) ──

                    # Strategy A: ForcedGarageActivity — most reliable,
                    # use it FIRST (was Strategy C in v1.32)
                    if vv_attempt <= 1:
                        log.info("UI_RST: Using ForcedGarageActivity "
                                 "to switch vehicle (attempt %d)",
                                 vv_attempt)
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input keyevent BACK"],
                            capture_output=True, timeout=10)
                        time.sleep(2)
                        subprocess.run(
                            ["adb", "shell", "am", "start", "-W", "-n",
                             f"{VW_PACKAGE}/com.vw.myVW.activities."
                             "ForcedGarageActivity"],
                            capture_output=True, timeout=30, text=True)
                        time.sleep(5)
                        self._dismiss_system_dialogs()
                        self._dismiss_vw_alert_dialogs()

                        retry_xml = self._dump_ui_xml()
                        self._tap_atlas_in_garage(retry_xml, "primary")
                        time.sleep(12)

                    # Strategy B: Swipe left/right on vehicle header
                    elif vv_attempt == 2:
                        log.info("UI_RST: Trying swipe-left to switch "
                                 "vehicle on dashboard")
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input swipe 900 520 100 520 400"],
                            capture_output=True, timeout=10)
                        time.sleep(5)

                    elif vv_attempt == 3:
                        log.info("UI_RST: Trying swipe-right")
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input swipe 100 520 900 520 400"],
                            capture_output=True, timeout=10)
                        time.sleep(5)

                    # Strategy C: More ForcedGarageActivity attempts
                    elif vv_attempt >= 4:
                        log.info("UI_RST: Re-trying "
                                 "ForcedGarageActivity (attempt %d)",
                                 vv_attempt)
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input keyevent BACK"],
                            capture_output=True, timeout=10)
                        time.sleep(2)
                        subprocess.run(
                            ["adb", "shell", "am", "start", "-W", "-n",
                             f"{VW_PACKAGE}/com.vw.myVW.activities."
                             "ForcedGarageActivity"],
                            capture_output=True, timeout=30, text=True)
                        time.sleep(5)
                        self._dismiss_system_dialogs()
                        self._dismiss_vw_alert_dialogs()

                        retry_xml = self._dump_ui_xml()
                        self._tap_atlas_in_garage(retry_xml, "retry")
                        time.sleep(12)

                else:
                    # No vehicleNameTextView — toolbar may be collapsed
                    # or dashboard still loading. Use ICE content check
                    # to verify vehicle identity even without header.
                    home_tab = self._find_ui_elements(
                        vv_xml, resource_id="home_nav_graph")
                    fg_act = self._get_foreground_activity() or ""

                    if (home_tab or "MainActivity" in fg_act):
                        # We're on a dashboard — check ICE content
                        is_atlas, confidence = (
                            self._verify_atlas_dashboard(vv_xml))
                        if is_atlas:
                            log.info("UI_RST: Atlas dashboard VERIFIED "
                                     "via ICE content (no header) — "
                                     "confidence=%s (attempt %d)",
                                     confidence, vv_attempt)
                            correct_vehicle = True
                            break

                        if confidence == "ev_content_present":
                            # Definitely on EV dashboard — switch NOW
                            wrong_vehicle_count += 1
                            log.warning("UI_RST: EV content detected "
                                        "without header — WRONG VEHICLE "
                                        "(attempt %d, confidence=%s)",
                                        vv_attempt, confidence)
                            # Use ForcedGarageActivity to switch
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input keyevent BACK"],
                                capture_output=True, timeout=10)
                            time.sleep(2)
                            subprocess.run(
                                ["adb", "shell", "am", "start", "-W",
                                 "-n",
                                 f"{VW_PACKAGE}/com.vw.myVW.activities."
                                 "ForcedGarageActivity"],
                                capture_output=True, timeout=30,
                                text=True)
                            time.sleep(5)
                            self._dismiss_system_dialogs()
                            self._dismiss_vw_alert_dialogs()
                            retry_xml = self._dump_ui_xml()
                            self._tap_atlas_in_garage(
                                retry_xml, "ev-fix")
                            time.sleep(12)
                            continue

                        # Inconclusive — try scrolling up to reveal
                        # the header for a definitive check
                        log.info("UI_RST: On dashboard but vehicle "
                                 "identity inconclusive (%s) — "
                                 "scrolling up to expand toolbar "
                                 "(attempt %d)", confidence, vv_attempt)
                        for _sw in range(2):
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input swipe 540 400 540 1200 400"],
                                capture_output=True, timeout=10)
                            time.sleep(1)
                        time.sleep(5)
                    else:
                        log.info("UI_RST: No vehicleNameTextView, "
                                 "no home tab — transitioning "
                                 "(attempt %d, fg=%s)",
                                 vv_attempt,
                                 (fg_act or "?")[:60])
                        # v1.55: If VW app is NOT in foreground,
                        # re-launch it instead of just waiting
                        if VW_PACKAGE not in fg_act:
                            log.info("UI_RST: VW app not in foreground"
                                     " — re-launching (attempt %d)",
                                     vv_attempt)
                            subprocess.run(
                                ["adb", "shell", "am", "start",
                                 "-W", "-n",
                                 f"{VW_PACKAGE}/com.vw.myVW."
                                 "activities.MainActivity"],
                                capture_output=True, timeout=30,
                                text=True)
                            time.sleep(8)
                            self._dismiss_system_dialogs()
                            self._dismiss_vw_alert_dialogs()
                        else:
                            time.sleep(8)

            if not correct_vehicle and wrong_vehicle_count == 0:
                # v1.52.2: Do one final ICE content check before
                # proceeding — don't silently proceed on wrong vehicle
                final_xml = self._dump_ui_xml()
                if final_xml:
                    is_atlas, confidence = (
                        self._verify_atlas_dashboard(final_xml))
                    if is_atlas:
                        log.info("UI_RST: Final check — Atlas VERIFIED "
                                 "via ICE content (confidence=%s)",
                                 confidence)
                        correct_vehicle = True
                    elif confidence == "ev_content_present":
                        log.error("UI_RST: Final check — EV content "
                                  "detected! WRONG VEHICLE — aborting")
                        return {"status": "error",
                                "message": "EV dashboard detected "
                                           "(expected Atlas ICE)"}
                    else:
                        log.warning("UI_RST: Vehicle name never "
                                    "appeared in %d checks and ICE "
                                    "content inconclusive (%s) — "
                                    "trying ForcedGarageActivity",
                                    8, confidence)
                        # v1.55: Try ForcedGarageActivity before
                        # giving up — don't just proceed cautiously
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input keyevent BACK"],
                            capture_output=True, timeout=10)
                        time.sleep(2)
                        subprocess.run(
                            ["adb", "shell", "am", "start",
                             "-W", "-n",
                             f"{VW_PACKAGE}/com.vw.myVW."
                             "activities."
                             "ForcedGarageActivity"],
                            capture_output=True, timeout=30,
                            text=True)
                        time.sleep(5)
                        self._dismiss_system_dialogs()
                        self._dismiss_vw_alert_dialogs()
                        garage_xml = self._dump_ui_xml()
                        self._tap_atlas_in_garage(
                            garage_xml, "last-resort")
                        time.sleep(12)
                        # Re-verify after ForcedGarageActivity
                        final2_xml = self._dump_ui_xml()
                        if final2_xml:
                            is_atlas2, conf2 = (
                                self._verify_atlas_dashboard(
                                    final2_xml))
                            if is_atlas2:
                                log.info("UI_RST: Atlas VERIFIED "
                                         "after ForcedGarageActivity"
                                         " last-resort "
                                         "(confidence=%s)", conf2)
                                correct_vehicle = True
                            else:
                                log.warning("UI_RST: Still not Atlas"
                                            " after "
                                            "ForcedGarageActivity "
                                            "last-resort (%s) — "
                                            "proceeding cautiously",
                                            conf2)
                else:
                    log.warning("UI_RST: Vehicle name never appeared "
                                "in %d checks, no XML for final "
                                "check — trying ForcedGarageActivity",
                                8)
                    # v1.55: Try ForcedGarageActivity even without
                    # XML from final check
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         "input keyevent BACK"],
                        capture_output=True, timeout=10)
                    time.sleep(2)
                    subprocess.run(
                        ["adb", "shell", "am", "start", "-W", "-n",
                         f"{VW_PACKAGE}/com.vw.myVW.activities."
                         "ForcedGarageActivity"],
                        capture_output=True, timeout=30, text=True)
                    time.sleep(5)
                    self._dismiss_system_dialogs()
                    self._dismiss_vw_alert_dialogs()
                    garage_xml = self._dump_ui_xml()
                    self._tap_atlas_in_garage(
                        garage_xml, "no-xml-last-resort")
                    time.sleep(12)
            elif not correct_vehicle:
                log.error("UI_RST: Wrong vehicle dashboard loaded "
                          "%d times — aborting", wrong_vehicle_count)
                return {"status": "error",
                        "message": "Wrong vehicle dashboard loaded "
                                   "(expected Atlas)"}

            # ── XML-BASED BUTTON SEARCH + BLIND TAP FALLBACK ──
            # v1.52.2: Try XML-based search for remoteStartButton FIRST
            # to get actual coordinates. Only fall back to blind tap at
            # hardcoded position if XML search fails.
            imm_btn_clicked = False
            blind_xml = None
            BLIND_BTN_X, BLIND_BTN_Y = 360, 889

            # v1.53.17: One more PIN dialog check before button search
            pre_btn_xml = self._dump_ui_xml()
            if pre_btn_xml and self._dismiss_pin_dialog(pre_btn_xml):
                log.info("UI_RST: PIN dialog dismissed before button "
                         "search — re-expanding toolbar")
                for _sw in range(2):
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         "input swipe 540 400 540 1200 400"],
                        capture_output=True, timeout=10)
                    time.sleep(1)
                time.sleep(2)

            # First: try XML-based button search (3 attempts)
            for xml_attempt in range(3):
                # Scroll up to expand toolbar first
                if xml_attempt > 0:
                    log.info("UI_RST: Scrolling up to expand toolbar "
                             "before XML search retry...")
                    for _sw in range(2):
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input swipe 540 400 540 1200 400"],
                            capture_output=True, timeout=10)
                        time.sleep(1)
                    time.sleep(3)

                pre_xml = self._dump_ui_xml()
                if not pre_xml:
                    time.sleep(2)
                    continue

                # Search for remoteStartButton by resource ID
                rst_btn = self._find_ui_elements(
                    pre_xml, resource_id="remoteStartButton")
                if rst_btn:
                    btn_x, btn_y = rst_btn[0][0], rst_btn[0][1]
                    btn_enabled = rst_btn[0][3].get("enabled", "")
                    btn_bounds = rst_btn[0][3].get("bounds", "")
                    log.info("UI_RST: XML SEARCH found "
                             "remoteStartButton at (%d,%d) "
                             "enabled=%s bounds=%s (attempt %d)",
                             btn_x, btn_y, btn_enabled, btn_bounds,
                             xml_attempt)
                    if btn_enabled == "true":
                        self._adb_tap(btn_x, btn_y,
                                      label="rst-xml-found")
                        time.sleep(5)
                        # Verify bottom sheet opened
                        verify_xml = self._dump_ui_xml()
                        if verify_xml:
                            bs_check = (
                                self._find_ui_elements(
                                    verify_xml, text="Start") or
                                self._find_ui_elements(
                                    verify_xml,
                                    resource_id="stopEngineButton") or
                                self._find_ui_elements(
                                    verify_xml, text="Enter your") or
                                self._find_ui_elements(
                                    verify_xml,
                                    resource_id="spinEditText"))
                            if bs_check:
                                log.info("UI_RST: XML-found button "
                                         "opened bottom sheet!")
                                imm_btn_clicked = True
                                blind_xml = verify_xml
                                break
                        # Also update blind tap coordinates from
                        # actual button position for future use
                        BLIND_BTN_X, BLIND_BTN_Y = btn_x, btn_y
                        log.info("UI_RST: Updated blind tap coords "
                                 "to (%d,%d) from XML", btn_x, btn_y)
                    else:
                        log.info("UI_RST: remoteStartButton found "
                                 "but DISABLED — waiting for enable")
                        # v1.53.18: Wait up to 30s for button to
                        # become enabled (app loading after cold
                        # launch). Poll every 5 seconds.
                        btn_became_enabled = False
                        for wait_i in range(6):
                            time.sleep(5)
                            wait_xml = self._dump_ui_xml()
                            if not wait_xml:
                                continue
                            wait_btn = self._find_ui_elements(
                                wait_xml,
                                resource_id="remoteStartButton")
                            if wait_btn:
                                we = wait_btn[0][3].get(
                                    "enabled", "false")
                                btn_x = wait_btn[0][0]
                                btn_y = wait_btn[0][1]
                                log.info(
                                    "UI_RST: Wait %d/6 — enabled=%s "
                                    "at (%d,%d)", wait_i + 1, we,
                                    btn_x, btn_y)
                                if we == "true":
                                    btn_became_enabled = True
                                    break
                            else:
                                log.info(
                                    "UI_RST: Wait %d/6 — button "
                                    "gone from XML", wait_i + 1)
                        BLIND_BTN_X, BLIND_BTN_Y = btn_x, btn_y
                        if btn_became_enabled:
                            log.info("UI_RST: Button now ENABLED — "
                                     "tapping at (%d,%d)",
                                     btn_x, btn_y)
                            self._adb_tap(btn_x, btn_y,
                                          label="rst-enabled-wait")
                            time.sleep(5)
                            ve_xml = self._dump_ui_xml()
                            if ve_xml:
                                bs_chk = (
                                    self._find_ui_elements(
                                        ve_xml, text="Start") or
                                    self._find_ui_elements(
                                        ve_xml,
                                        resource_id=(
                                            "stopEngineButton")) or
                                    self._find_ui_elements(
                                        ve_xml,
                                        text="Enter your") or
                                    self._find_ui_elements(
                                        ve_xml,
                                        resource_id="spinEditText"))
                                if bs_chk:
                                    log.info("UI_RST: Bottom sheet "
                                             "opened after enable "
                                             "wait!")
                                    imm_btn_clicked = True
                                    blind_xml = ve_xml
                        else:
                            log.warning(
                                "UI_RST: Button still disabled after "
                                "30s wait — tapping anyway")
                            self._adb_tap(btn_x, btn_y,
                                          label="rst-still-disabled")
                            time.sleep(5)
                            ve_xml = self._dump_ui_xml()
                            if ve_xml:
                                bs_chk = (
                                    self._find_ui_elements(
                                        ve_xml, text="Start") or
                                    self._find_ui_elements(
                                        ve_xml,
                                        resource_id=(
                                            "stopEngineButton")) or
                                    self._find_ui_elements(
                                        ve_xml,
                                        text="Enter your") or
                                    self._find_ui_elements(
                                        ve_xml,
                                        resource_id="spinEditText"))
                                if bs_chk:
                                    log.info("UI_RST: Bottom sheet "
                                             "opened despite disabled"
                                             " flag!")
                                    imm_btn_clicked = True
                                    blind_xml = ve_xml
                    break  # Found button, stop XML search

                # Also try "Remote start" text search
                rst_text = self._find_ui_elements(
                    pre_xml, text="Remote start")
                if rst_text:
                    txt_x, txt_y = rst_text[0][0], rst_text[0][1]
                    log.info("UI_RST: XML SEARCH found 'Remote start' "
                             "text at (%d,%d) (attempt %d)",
                             txt_x, txt_y, xml_attempt)
                    BLIND_BTN_X, BLIND_BTN_Y = txt_x, txt_y
                    break  # Found text, stop XML search

                log.info("UI_RST: XML search — no remoteStartButton "
                         "or 'Remote start' text (attempt %d)",
                         xml_attempt)
                time.sleep(2)

            # Second: blind tap (using XML-updated or hardcoded coords)
            if not imm_btn_clicked:
                for blind_attempt in range(3):
                    log.info("UI_RST: BLIND TAP attempt %d/3 at "
                             "(%d,%d)%s",
                             blind_attempt + 1, BLIND_BTN_X,
                             BLIND_BTN_Y,
                             " (XML-updated)" if (BLIND_BTN_X != 360
                             or BLIND_BTN_Y != 889) else "")
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         f"input tap {BLIND_BTN_X} {BLIND_BTN_Y}"],
                        capture_output=True, timeout=10)
                    time.sleep(5)

                    # Check if the blind tap worked
                    blind_xml = self._dump_ui_xml()
                    if blind_xml:
                        bs_start_raw = self._find_ui_elements(
                            blind_xml, text="Start")
                        # Filter out "Start charging" false positives
                        bs_start = [
                            e for e in bs_start_raw
                            if (e[3].get("text", "").strip().lower()
                                == "start")
                        ]
                        bs_stop_btn = self._find_ui_elements(
                            blind_xml, resource_id="stopEngineButton")
                        bs_any = (bs_start or bs_stop_btn or
                                  self._find_ui_elements(
                                      blind_xml, text="Enter your") or
                                  self._find_ui_elements(
                                      blind_xml,
                                      resource_id="spinEditText"))
                        if bs_any:
                            log.info("UI_RST: BLIND TAP opened bottom "
                                     "sheet! (attempt %d)",
                                     blind_attempt + 1)
                            imm_btn_clicked = True
                            break

                        # Check if Chrome opened (disabled button)
                        blind_fg = self._get_foreground_activity()
                        if blind_fg and "chrome" in blind_fg.lower():
                            log.info("UI_RST: BLIND TAP hit disabled "
                                     "button (Chrome opened). Going "
                                     "back.")
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input keyevent BACK"],
                                capture_output=True, timeout=10)
                            time.sleep(2)
                            break

                    if blind_attempt < 2 and not imm_btn_clicked:
                        log.info("UI_RST: Scrolling up to re-expand "
                                 "toolbar before blind tap retry...")
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input swipe 360 400 360 900 300"],
                            capture_output=True, timeout=10)
                        time.sleep(3)

            if not imm_btn_clicked:
                log.info("UI_RST: BLIND TAP did not open "
                         "bottom sheet after 3 attempts — "
                         "will try retry loop")

            if imm_btn_clicked:
                # Skip all the dialog/tab/retry machinery — go straight
                # to bottom-sheet handling
                log.info("UI_RST: Skipping retry loop — button was "
                         "clicked via immediate check")
                time.sleep(5)
                # Fall through to bottom-sheet handling below
            else:
                # ── Original flow continues ──

                # Step 1.5a: Dismiss any VW alert dialogs (e.g. "Vehicle
                # Location Unknown") that may have appeared after tapping
                # Atlas. These block the dashboard and hide all buttons
                # from uiautomator.
                self._dismiss_vw_alert_dialogs()
                self._dismiss_system_dialogs()

                # Step 1.5b: Ensure we're on the Home tab
                xml = self._dump_ui_xml()
                if xml:
                    nav_tab = self._find_ui_elements(
                        xml, resource_id="navigation_nav_graph")
                    home_tab = self._find_ui_elements(
                        xml, resource_id="home_nav_graph")
                    nav_is_active = (nav_tab and
                                     nav_tab[0][3].get("clickable") == "false")
                    home_is_active = (home_tab and
                                      home_tab[0][3].get("clickable") == "false")
                    if nav_is_active:
                        log.info("UI_RST: On Navigation tab — switching "
                                 "to Home tab")
                        if home_tab:
                            hx, hy = home_tab[0][0], home_tab[0][1]
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 f"input tap {hx} {hy}"],
                                capture_output=True, timeout=10)
                            time.sleep(5)
                        else:
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input tap 72 1460"],
                                capture_output=True, timeout=10)
                            time.sleep(5)
                        self._dismiss_vw_alert_dialogs()
                    elif home_is_active:
                        log.info("UI_RST: Already on Home tab")
                    else:
                        log.info("UI_RST: Unknown tab state — tapping "
                                 "Home tab at (72,1460)")
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input tap 72 1460"],
                            capture_output=True, timeout=10)
                        time.sleep(5)
                        self._dismiss_vw_alert_dialogs()

                # Step 2: Check foreground + take diagnostic screencap
                self._wake_screen()
                time.sleep(1)
                self._dismiss_system_dialogs()
                fg_step2 = self._get_foreground_activity()
                log.info("UI_RST: Step 2 foreground: %s",
                         (fg_step2 or "?")[:80])
                self._screencap()

            # Step 3: Find "Remote start" button on the dashboard
            # Strategy: dismiss crash dialogs, scroll to top (expand
            # collapsing toolbar), then search with retries.
            # SKIP if the immediate post-Atlas check already clicked it.
            elems = None
            search_texts = (
                ["Stop engine", "Stop", "Engine running",
                 "Remote start", "Turn off"]
                if stop else ["Remote start"]
            )
            search_rids = ["remoteStartButton"]
            if stop:
                search_rids += ["stopEngineButton", "remoteStopButton",
                                "engineRunningButton", "remoteStartStopButton"]

            for attempt in range(5 if not imm_btn_clicked else 0):
                # Wake screen + dismiss keyguard before every attempt
                self._wake_screen()
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "wm dismiss-keyguard"],
                    capture_output=True, timeout=10)
                # Close system dialogs (best-effort, can timeout on slow phone)
                try:
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         "am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS"],
                        capture_output=True, timeout=10)
                except subprocess.TimeoutExpired:
                    log.warning("UI_RST: CLOSE_SYSTEM_DIALOGS timed out "
                                "(non-critical)")
                time.sleep(1)
                self._dismiss_system_dialogs()

                # Verify VW app is still in foreground
                fg = self._get_foreground_activity()
                if VW_PACKAGE not in (fg or ""):
                    log.info("UI_RST: VW app lost foreground (%s) — "
                             "full re-navigation", (fg or "?")[:60])
                    self._wake_screen()
                    # Use MainActivity (not ForcedGarageActivity which
                    # always opens the wrong vehicle)
                    am_re = subprocess.run(
                        ["adb", "shell", "am", "start", "-W", "-n",
                         f"{VW_PACKAGE}/com.vw.myVW.activities.MainActivity"],
                        capture_output=True, timeout=30, text=True)
                    log.info("UI_RST: Re-nav am start: rc=%d out=%s",
                             am_re.returncode,
                             (am_re.stdout or "")[:200])
                    time.sleep(8)
                    self._dismiss_system_dialogs()
                    self._dismiss_vw_alert_dialogs()
                    # v1.52.2: Check dashboard and use
                    # ForcedGarageActivity if wrong vehicle
                    xml2 = self._dump_ui_xml()
                    if xml2:
                        is_atlas, conf = self._verify_atlas_dashboard(
                            xml2)
                        if not is_atlas:
                            log.warning("UI_RST: Re-nav still on "
                                        "wrong vehicle (%s) — "
                                        "trying ForcedGarageActivity",
                                        conf)
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input keyevent BACK"],
                                capture_output=True, timeout=10)
                            time.sleep(2)
                            subprocess.run(
                                ["adb", "shell", "am", "start",
                                 "-W", "-n",
                                 f"{VW_PACKAGE}/com.vw.myVW."
                                 "activities."
                                 "ForcedGarageActivity"],
                                capture_output=True, timeout=30,
                                text=True)
                            time.sleep(5)
                            self._dismiss_system_dialogs()
                            self._dismiss_vw_alert_dialogs()
                            retry_xml = self._dump_ui_xml()
                            self._tap_atlas_in_garage(
                                retry_xml, "renav")
                            time.sleep(12)
                    self._wake_screen()
                    self._dismiss_system_dialogs()

                # ── Dashboard sanity check ──
                # Verify we're still on the Atlas vehicle dashboard.
                # Recovery gestures (banner dismiss, pull-to-refresh,
                # scrolling) can accidentally navigate to Trip stats,
                # charge history, directions/map, etc.
                # v1.61.6: Check on EVERY attempt (not just attempt>0)
                # and use force-stop + relaunch instead of unreliable
                # BACK key to recover from sub-pages.
                dash_check_xml = self._dump_ui_xml()
                if dash_check_xml:
                    # Check for known non-dashboard screens
                    trip_stats = self._find_ui_elements(
                        dash_check_xml, text="Trip stats")
                    fuel_btn = self._find_ui_elements(
                        dash_check_xml,
                        resource_id="fuelEconomyButton")
                    charge_hist = self._find_ui_elements(
                        dash_check_xml, text="Charge history")
                    # v1.61.6: Also detect directions/map/navigation
                    directions = self._find_ui_elements(
                        dash_check_xml, text="Directions")
                    navigate_el = self._find_ui_elements(
                        dash_check_xml, text="Navigate")
                    route_el = self._find_ui_elements(
                        dash_check_xml, text="Route")
                    if (trip_stats or fuel_btn or charge_hist
                            or directions or navigate_el or route_el):
                        page_name = ("Trip stats" if trip_stats
                                     else "Directions/Map"
                                     if (directions or navigate_el
                                         or route_el)
                                     else "Charge history"
                                     if charge_hist else "sub-page")
                        log.warning("UI_RST: Navigated away to %s — "
                                    "force-restarting VW app "
                                    "(attempt %d)", page_name, attempt)
                        # v1.61.6: Force-stop + relaunch clears the
                        # navigation stack reliably (BACK key often
                        # fails or goes to launcher instead)
                        subprocess.run(
                            ["adb", "shell", "am", "force-stop",
                             VW_PACKAGE],
                            capture_output=True, timeout=10)
                        time.sleep(3)
                        subprocess.run(
                            ["adb", "shell", "am", "start", "-n",
                             f"{VW_PACKAGE}/com.vw.myVW.activities."
                             "MainActivity"],
                            capture_output=True, timeout=15)
                        time.sleep(8)
                        self._dismiss_system_dialogs()
                        self._dismiss_vw_alert_dialogs()
                        # Re-dump to verify we're back on dashboard
                        back_xml = self._dump_ui_xml()
                        if back_xml:
                            vn = self._find_ui_elements(
                                back_xml,
                                resource_id="vehicleNameTextView")
                            if vn:
                                log.info("UI_RST: Back on dashboard "
                                         "after force-restart: %s",
                                         vn[0][3].get("text", ""))
                            else:
                                log.warning("UI_RST: Still not on "
                                            "dashboard after "
                                            "force-restart")
                    else:
                        # Verify correct vehicle (not ID. Buzz)
                        # v1.52.2: Use ICE content check too
                        is_atlas_sc, conf_sc = (
                            self._verify_atlas_dashboard(
                                dash_check_xml))
                        vn_check = self._find_ui_elements(
                            dash_check_xml,
                            resource_id="vehicleNameTextView")
                        if not is_atlas_sc and (
                                conf_sc == "ev_content_present" or
                                (vn_check and "atlas" not in
                                 vn_check[0][3].get(
                                     "text", "").lower())):
                            wrong_name = (
                                vn_check[0][3].get("text", "?")
                                if vn_check else f"(no header, "
                                f"{conf_sc})")
                            log.warning("UI_RST: On wrong vehicle '%s'"
                                        " dashboard (attempt %d) — "
                                        "using ForcedGarageActivity",
                                        wrong_name, attempt)
                            # v1.52.2: Use ForcedGarageActivity
                            # (most reliable) instead of swipes/menu
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input keyevent BACK"],
                                capture_output=True, timeout=10)
                            time.sleep(2)
                            subprocess.run(
                                ["adb", "shell", "am", "start",
                                 "-W", "-n",
                                 f"{VW_PACKAGE}/com.vw.myVW."
                                 "activities."
                                 "ForcedGarageActivity"],
                                capture_output=True, timeout=30,
                                text=True)
                            time.sleep(5)
                            self._dismiss_system_dialogs()
                            self._dismiss_vw_alert_dialogs()
                            retry_xml = self._dump_ui_xml()
                            self._tap_atlas_in_garage(
                                retry_xml, "sanity")
                            time.sleep(12)

                # CRITICAL: Check for the button BEFORE any UI interaction
                # (interstitial/dialog dismissals, scrolling) which can
                # collapse the toolbar and trigger a vehicle status re-fetch
                # that disables the button for 30+ seconds.
                skip_scroll = False
                early_found = False
                pre_xml = self._dump_ui_xml()
                if pre_xml:
                    pre_btn = self._find_ui_elements(
                        pre_xml, resource_id="remoteStartButton")
                    if pre_btn:
                        btn_enabled = pre_btn[0][3].get("enabled")
                        btn_bounds = pre_btn[0][3].get("bounds", "")
                        log.info("UI_RST: Early check — button found, "
                                 "enabled=%s bounds=%s (attempt %d)",
                                 btn_enabled, btn_bounds, attempt)
                        if btn_enabled == "true":
                            log.info("UI_RST: Button ENABLED — skipping "
                                     "interstitials/scroll, clicking now")
                            # Dismiss any promo banner that overlaps
                            mc_pre = self._find_ui_elements(
                                pre_xml, resource_id="closeButton")
                            if mc_pre:
                                log.info("UI_RST: Dismissing banner before "
                                         "click at (%d,%d)",
                                         mc_pre[0][0], mc_pre[0][1])
                                subprocess.run(
                                    ["adb", "shell", "su", "-c",
                                     f"input tap {mc_pre[0][0]} "
                                     f"{mc_pre[0][1]}"],
                                    capture_output=True, timeout=10)
                                time.sleep(4)
                                # Re-dump to get fresh button position
                                pre_xml = self._dump_ui_xml() or pre_xml
                                pre_btn = self._find_ui_elements(
                                    pre_xml, resource_id="remoteStartButton")
                            xml = pre_xml
                            skip_scroll = True
                            early_found = True
                            elems = pre_btn
                            if elems:
                                log.info("UI_RST: Found button via "
                                         "resource_id=remoteStartButton "
                                         "(early check, attempt %d)", attempt)
                                break  # skip to button-found handling
                        else:
                            # Button found but disabled — scrolling makes
                            # it worse, skip scroll and wait for enable
                            log.info("UI_RST: Button disabled early check — "
                                     "skipping scroll (scroll disables it)")
                            skip_scroll = True
                            xml = pre_xml
                    else:
                        log.info("UI_RST: Early check — button NOT found "
                                 "in XML (attempt %d)", attempt)
                else:
                    log.warning("UI_RST: Early XML dump failed "
                                "(attempt %d)", attempt)

                # Only dismiss interstitials/dialogs if we didn't already
                # find the button enabled (those dismissals can collapse
                # the toolbar and disrupt button state)
                if not early_found:
                    self._dismiss_vw_interstitials()
                    self._dismiss_vw_alert_dialogs()

                if not skip_scroll:
                    # Scroll UP to expand the collapsing AppBar toolbar.
                    # Only do this when the button is not in the XML at all
                    # (toolbar is collapsed and hiding the commands area).
                    log.info("UI_RST: Scrolling up to expand toolbar "
                             "(attempt %d)...", attempt)
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         "input swipe 360 300 360 1000 500"],
                        capture_output=True, timeout=10)
                    time.sleep(2)
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         "input swipe 360 300 360 1000 500"],
                        capture_output=True, timeout=10)
                    time.sleep(2)

                    if attempt >= 3:
                        log.info("UI_RST: Scrolling down (attempt %d)...",
                                 attempt)
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input swipe 360 900 360 400 300"],
                            capture_output=True, timeout=10)
                        time.sleep(2)

                    xml = self._dump_ui_xml()
                    if not xml:
                        log.error("UI_RST: Cannot get UI XML (attempt %d)",
                                  attempt)
                        time.sleep(2)
                        continue

                # Save XML for debugging
                try:
                    with open(f"/share/debug_xml_attempt{attempt}.txt",
                              "w") as f:
                        f.write(xml)
                    log.info("UI_RST: Saved XML (%d bytes) to "
                             "/share/debug_xml_attempt%d.txt",
                             len(xml), attempt)
                except Exception:
                    pass

                self._screencap()
                try:
                    import shutil
                    shutil.copy2("/share/vw_screen.png",
                                 f"/share/debug_screen_attempt{attempt}.png")
                except Exception:
                    pass

                if attempt == 0:
                    self._log_dashboard_buttons(xml)

                # Search by resource ID
                for rid in search_rids:
                    elems = self._find_ui_elements(xml, resource_id=rid)
                    if elems:
                        log.info("UI_RST: Found button via resource_id=%s "
                                 "(attempt %d)", rid, attempt)
                        break
                if elems:
                    break

                # Search by text
                for txt in search_texts:
                    elems = self._find_ui_elements(xml, text=txt)
                    if elems:
                        log.info("UI_RST: Found button via text='%s' "
                                 "(attempt %d)", txt, attempt)
                        break
                if elems:
                    break

                # Search by content-desc
                desc_list = (
                    ["Stop engine", "Engine running", "Remote start",
                     "Stop", "Turn off"]
                    if stop else ["Remote start"]
                )
                for desc in desc_list:
                    elems = self._find_ui_elements(xml, content_desc=desc)
                    if elems:
                        log.info("UI_RST: Found via content_desc='%s' "
                                 "(attempt %d)", desc, attempt)
                        break
                if elems:
                    break

                log.info("UI_RST: Button not found (attempt %d/5)", attempt)

                # --- Recovery: dashboard loaded but button missing ---
                # VW app sometimes hides remoteStartButton after errors
                # (e.g., error 802) while still showing climate/lock.
                dashboard_loaded = False
                if xml:
                    climate_btn = self._find_ui_elements(
                        xml, resource_id="climateButton")
                    lock_btn = self._find_ui_elements(
                        xml, resource_id="lockButton")
                    if climate_btn or lock_btn:
                        dashboard_loaded = True
                        log.info(
                            "UI_RST: Dashboard loaded (climate=%s, "
                            "lock=%s) but button absent — recovery "
                            "(attempt %d)",
                            bool(climate_btn), bool(lock_btn), attempt)

                if dashboard_loaded and attempt <= 1:
                    # Phase 1: dismiss promo banner + pull-to-refresh
                    close_btn = self._find_ui_elements(
                        xml, resource_id="closeButton")
                    if close_btn:
                        cbx, cby = close_btn[0][0], close_btn[0][1]
                        log.info("UI_RST: Recovery: dismiss promo banner "
                                 "at (%d,%d)", cbx, cby)
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             f"input tap {cbx} {cby}"],
                            capture_output=True, timeout=10)
                        time.sleep(2)
                    log.info("UI_RST: Recovery: pull-to-refresh")
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         "input swipe 540 800 540 1800 800"],
                        capture_output=True, timeout=10)
                    time.sleep(8)
                    rec_xml = self._dump_ui_xml()
                    if rec_xml:
                        # v1.61.6: Check if pull-to-refresh or banner
                        # dismiss accidentally navigated to Trip stats
                        # or Directions/Map
                        ts_chk = self._find_ui_elements(
                            rec_xml, text="Trip stats")
                        dir_chk = self._find_ui_elements(
                            rec_xml, text="Directions")
                        nav_chk = self._find_ui_elements(
                            rec_xml, text="Navigate")
                        rt_chk = self._find_ui_elements(
                            rec_xml, text="Route")
                        fb_chk = self._find_ui_elements(
                            rec_xml,
                            resource_id="fuelEconomyButton")
                        if (ts_chk or dir_chk or nav_chk
                                or rt_chk or fb_chk):
                            sub = ("Trip stats" if ts_chk
                                   else "Directions/Map"
                                   if (dir_chk or nav_chk or rt_chk)
                                   else "sub-page")
                            log.warning(
                                "UI_RST: Recovery gesture landed on "
                                "%s — force-restarting VW app", sub)
                            subprocess.run(
                                ["adb", "shell", "am", "force-stop",
                                 VW_PACKAGE],
                                capture_output=True, timeout=10)
                            time.sleep(3)
                            subprocess.run(
                                ["adb", "shell", "am", "start", "-n",
                                 f"{VW_PACKAGE}/com.vw.myVW."
                                 "activities.MainActivity"],
                                capture_output=True, timeout=15)
                            time.sleep(8)
                            self._dismiss_system_dialogs()
                            self._dismiss_vw_alert_dialogs()
                            continue  # retry from top of loop
                        for rid in search_rids:
                            rs = self._find_ui_elements(
                                rec_xml, resource_id=rid)
                            if rs:
                                log.info("UI_RST: Recovery found %s "
                                         "after pull-to-refresh", rid)
                                elems = rs
                                xml = rec_xml
                                break
                        if elems:
                            break

                elif dashboard_loaded and attempt == 2:
                    # Phase 2: force-kill VW app + full restart
                    log.info("UI_RST: Recovery phase 2: force-stop + "
                             "restart VW app via MainActivity")
                    subprocess.run(
                        ["adb", "shell", "am", "force-stop", VW_PACKAGE],
                        capture_output=True, timeout=10)
                    time.sleep(3)
                    subprocess.run(
                        ["adb", "shell", "am", "start", "-W", "-n",
                         f"{VW_PACKAGE}/com.vw.myVW.activities.MainActivity"],
                        capture_output=True, timeout=30, text=True)
                    time.sleep(8)
                    self._dismiss_system_dialogs()
                    self._dismiss_vw_alert_dialogs()
                    # Try options menu vehicle switch
                    if self._switch_vehicle_via_menu():
                        log.info("UI_RST: Recovery: menu switch "
                                 "succeeded after restart")
                    else:
                        log.warning("UI_RST: Recovery: menu switch "
                                    "failed after restart")
                    time.sleep(5)
                    # Verify correct vehicle
                    rv_xml = self._dump_ui_xml()
                    if rv_xml:
                        is_atlas, conf = (
                            self._verify_atlas_dashboard(rv_xml))
                        if not is_atlas:
                            log.warning("UI_RST: Recovery restart "
                                        "wrong vehicle (%s) — "
                                        "trying ForcedGarageActivity",
                                        conf)
                            # v1.55: Use ForcedGarageActivity (most
                            # reliable) instead of just a swipe
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input keyevent BACK"],
                                capture_output=True, timeout=10)
                            time.sleep(2)
                            subprocess.run(
                                ["adb", "shell", "am", "start",
                                 "-W", "-n",
                                 f"{VW_PACKAGE}/com.vw.myVW."
                                 "activities."
                                 "ForcedGarageActivity"],
                                capture_output=True, timeout=30,
                                text=True)
                            time.sleep(5)
                            self._dismiss_system_dialogs()
                            self._dismiss_vw_alert_dialogs()
                            rec_garage_xml = (
                                self._dump_ui_xml())
                            self._tap_atlas_in_garage(
                                rec_garage_xml,
                                "recovery-phase2")
                            time.sleep(12)
                    rec_xml = self._dump_ui_xml()
                    if rec_xml:
                        for rid in search_rids:
                            rs = self._find_ui_elements(
                                rec_xml, resource_id=rid)
                            if rs:
                                log.info("UI_RST: Recovery found %s "
                                         "after app restart", rid)
                                elems = rs
                                xml = rec_xml
                                break
                        if elems:
                            break

                time.sleep(3)

            if not elems and not imm_btn_clicked:
                log.error("UI_RST: Cannot find Remote start/stop button "
                          "after 5 attempts")
                log.error("UI_RST: Full UI XML dump:\n%s",
                          (xml or "")[:8000])
                self._screencap()
                return False

            action_elems = []  # may be set by quick-check below

            if not imm_btn_clicked:
                cx, cy = elems[0][0], elems[0][1]
                btn_attrs = elems[0][3]

                # Dismiss the "Scheduled App Maintenance" / "Special offer"
                # carousel banner if present — it may be blocking button
                # enablement.  Dismiss FIRST, then re-check button state.
                maint_close = self._find_ui_elements(
                    xml, resource_id="closeButton")
                if maint_close:
                    mcx, mcy = maint_close[0][0], maint_close[0][1]
                    # v1.53.18: Verify this closeButton is actually
                    # a banner close and not a nav element that will
                    # take us to Help & Support.  Banner closes are
                    # typically in the upper portion of the screen.
                    if mcy > 1500:
                        log.info("UI_RST: Skipping closeButton at "
                                 "(%d,%d) — too low on screen, "
                                 "likely not a banner close",
                                 mcx, mcy)
                    else:
                        log.info("UI_RST: Dismissing maintenance/promo "
                                 "banner at (%d,%d)", mcx, mcy)
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             f"input tap {mcx} {mcy}"],
                            capture_output=True, timeout=10)
                        time.sleep(4)
                    # Re-dump XML after banner dismissal — button may
                    # have become enabled once the overlay is gone.
                    xml_fresh = self._dump_ui_xml()
                    # v1.53.18: Check if we navigated away (e.g. to
                    # Help and Support page)
                    if xml_fresh:
                        help_check = self._find_ui_elements(
                            xml_fresh, text="Help and Support")
                        if help_check:
                            log.warning(
                                "UI_RST: Banner dismiss navigated to "
                                "Help and Support — pressing BACK")
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input keyevent BACK"],
                                capture_output=True, timeout=10)
                            time.sleep(3)
                            xml_fresh = self._dump_ui_xml()
                    if xml_fresh:
                        xml = xml_fresh
                        fresh_btn = self._find_ui_elements(
                            xml, resource_id="remoteStartButton")
                        if fresh_btn:
                            cx, cy = fresh_btn[0][0], fresh_btn[0][1]
                            btn_attrs = fresh_btn[0][3]
                            log.info("UI_RST: After banner dismiss — "
                                     "enabled=%s clickable=%s",
                                     btn_attrs.get("enabled"),
                                     btn_attrs.get("clickable"))
                        else:
                            # Button vanished after banner dismiss —
                            # toolbar likely collapsed.  Scroll up to
                            # re-expand it and re-find the button.
                            log.warning("UI_RST: Button lost after "
                                        "banner dismiss — scrolling up")
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input swipe 360 300 360 1000 500"],
                                capture_output=True, timeout=10)
                            time.sleep(3)
                            xml2 = self._dump_ui_xml()
                            if xml2:
                                xml = xml2
                                rb = self._find_ui_elements(
                                    xml, resource_id="remoteStartButton")
                                if rb:
                                    cx, cy = rb[0][0], rb[0][1]
                                    btn_attrs = rb[0][3]
                                    log.info("UI_RST: Recovered button "
                                             "at (%d,%d) after scroll-up"
                                             " (enabled=%s)", cx, cy,
                                             btn_attrs.get("enabled"))
                                else:
                                    log.warning("UI_RST: Button still "
                                                "missing after scroll-up"
                                                " — using stale coords")

                # The VW app can mark dashboard command buttons as
                # enabled="false" but clickable="true" while loading vehicle
                # status.  A raw input tap on a disabled View doesn't reach
                # the onClick listener — Android discards it and the tap
                # falls through to the Owner's Manual link behind the button,
                # opening Chrome.  Wait longer for the button to enable
                # before resorting to Frida fallbacks.
                button_enabled = btn_attrs.get("enabled") != "false"

                if not button_enabled:
                    log.info("UI_RST: Button disabled (clickable=%s) — "
                             "waiting up to 30s for enable...",
                             btn_attrs.get("clickable"))

                    # Wait up to 30s for the button to enable itself
                    # (the app polls vehicle status and enables the button
                    # once it confirms remote start is available).
                    for wait_i in range(6):
                        time.sleep(5)
                        xml = self._dump_ui_xml()
                        if not xml:
                            continue
                        # Also dismiss any banner that reappeared
                        # v1.53.18: Only tap closeButton if it's in
                        # upper screen (not a nav element)
                        mc2 = self._find_ui_elements(
                            xml, resource_id="closeButton")
                        if mc2 and mc2[0][1] <= 1500:
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 f"input tap {mc2[0][0]} {mc2[0][1]}"],
                                capture_output=True, timeout=10)
                            time.sleep(3)
                            xml = self._dump_ui_xml() or xml
                            # Check for Help nav
                            hlp = self._find_ui_elements(
                                xml, text="Help and Support")
                            if hlp:
                                log.warning("UI_RST: closeButton went "
                                            "to Help page — BACK")
                                subprocess.run(
                                    ["adb", "shell", "su", "-c",
                                     "input keyevent BACK"],
                                    capture_output=True, timeout=10)
                                time.sleep(3)
                                xml = self._dump_ui_xml() or xml
                        check = self._find_ui_elements(
                            xml, resource_id="remoteStartButton")
                        if check and check[0][3].get("enabled") == "true":
                            cx, cy = check[0][0], check[0][1]
                            button_enabled = True
                            log.info("UI_RST: Button enabled after %ds",
                                     (wait_i + 1) * 5)
                            break

                if button_enabled:
                    # Final coordinate refresh — the banner dismiss or
                    # status poll can collapse the toolbar and shift the
                    # button.  Re-dump XML and get fresh coordinates to
                    # avoid tapping stale coords that miss the button.
                    final_xml = self._dump_ui_xml()
                    if final_xml:
                        final_btn = self._find_ui_elements(
                            final_xml, resource_id="remoteStartButton")
                        if final_btn:
                            new_cx = final_btn[0][0]
                            new_cy = final_btn[0][1]
                            if (new_cx, new_cy) != (cx, cy):
                                log.info("UI_RST: Button moved from "
                                         "(%d,%d) to (%d,%d) — using "
                                         "fresh coords",
                                         cx, cy, new_cx, new_cy)
                            cx, cy = new_cx, new_cy
                            xml = final_xml
                        else:
                            # Button vanished — scroll up to re-expand
                            # toolbar before tapping stale coords.
                            log.warning("UI_RST: Button vanished before "
                                        "tap — scrolling up to recover")
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input swipe 360 300 360 1000 500"],
                                capture_output=True, timeout=10)
                            time.sleep(2)
                            re_xml = self._dump_ui_xml()
                            if re_xml:
                                re_btn = self._find_ui_elements(
                                    re_xml, resource_id="remoteStartButton")
                                if re_btn:
                                    cx, cy = (re_btn[0][0],
                                              re_btn[0][1])
                                    xml = re_xml
                                    log.info("UI_RST: Recovered button "
                                             "at (%d,%d) after scroll",
                                             cx, cy)
                                else:
                                    log.warning("UI_RST: Button still "
                                                "not found after scroll "
                                                "— tapping old coords "
                                                "(%d,%d)", cx, cy)

                    # Normal tap — button is enabled
                    log.info("UI_RST: Tapping Remote start at (%d,%d)",
                             cx, cy)
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         f"input tap {cx} {cy}"],
                        capture_output=True, timeout=10)
                    time.sleep(3)

                    # Quick-check: dump XML right after tap to catch
                    # the bottom sheet before the lengthy safety checks
                    # (foreground, screencap, system dialogs) add ~15s
                    # of delay during which the sheet can auto-dismiss.
                    quick_xml = self._dump_ui_xml()
                    if quick_xml:
                        q_rid = ("secondCommandTextView"
                                 if action == "Start"
                                 else "firstCommandTextView")
                        q_hit = self._find_ui_elements(
                            quick_xml, resource_id=q_rid)
                        if not q_hit:
                            q_hit = [
                                e for e
                                in self._find_ui_elements(
                                    quick_xml, text=action)
                                if e[1] > 950]
                        if q_hit:
                            log.info(
                                "UI_RST: Quick-check found '%s' "
                                "in bottom sheet — skipping "
                                "safety checks", action)
                            # Jump straight to bottom sheet
                            # handling, bypassing the slow
                            # foreground/screencap/dialog path.
                            xml = quick_xml
                            action_elems = q_hit
                            imm_btn_clicked = True  # skip safety
                else:
                    # Button still disabled after 30s — try Frida fallbacks.
                    log.warning("UI_RST: Button still disabled after 30s — "
                                "trying NavController direct navigation")
                    nav_ok = self._frida_navigate_to("remote")
                    if nav_ok:
                        log.info("UI_RST: NavController navigation dispatched"
                                 " — waiting for screen...")
                        time.sleep(5)
                    else:
                        log.warning("UI_RST: NavController failed — "
                                    "trying Frida performClick")
                        frida_ok = self._frida_click_view("remoteStartButton")
                        if frida_ok:
                            log.info("UI_RST: Frida click dispatched — "
                                     "waiting for bottom sheet...")
                            time.sleep(5)
                        else:
                            log.warning("UI_RST: All Frida click methods "
                                        "failed — trying enable-then-tap")
                            self._frida_enable_view("remoteStartButton")
                            time.sleep(1)
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 f"input tap {cx} {cy}"],
                                capture_output=True, timeout=10)
                            time.sleep(5)

            # Check if we landed in Chrome (disabled button tap opens
            # Owner's Manual in Chrome instead of the remote start
            # bottom sheet).  If so, go back to the VW app and fail
            # with a clear error rather than parsing Chrome content.
            fg_after = self._get_foreground_activity()
            if fg_after and "chrome" in fg_after.lower():
                log.warning("UI_RST: Landed in Chrome (Owner's Manual) "
                            "— disabled button tap fell through. "
                            "Going back to VW app.")
                subprocess.run(
                    ["adb", "shell", "su", "-c", "input keyevent BACK"],
                    capture_output=True, timeout=10)
                time.sleep(2)
                # Re-launch VW app
                subprocess.run(
                    ["adb", "shell", "am", "start", "-W", "-n",
                     f"{VW_PACKAGE}/com.vw.myVW.activities.MainActivity"],
                    capture_output=True, timeout=30)
                time.sleep(3)
                self._screencap()
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                    json.dumps({
                        "status": "error",
                        "msg": "Remote start button was disabled — "
                               "the vehicle may need to be locked "
                               "first, or the app needs more time "
                               "to load vehicle status."}),
                    retain=False)
                return False

            # Take a screenshot for debugging
            if not imm_btn_clicked:
                self._screencap()

            # Step 4: Dismiss any system dialog that appeared
            if not imm_btn_clicked:
                self._dismiss_system_dialogs()

            # Step 5: Look for the bottom sheet with Start/Stop buttons
            # When blind tap already opened the bottom sheet, reuse the
            # XML from that check — a FRESH dump can collapse the bottom
            # sheet or cause it to dismiss.
            if imm_btn_clicked and blind_xml:
                xml = blind_xml
                log.info("UI_RST: Reusing blind-tap XML (%d bytes) "
                         "for bottom sheet search", len(xml))
            else:
                xml = self._dump_ui_xml()
            if not xml:
                log.error("UI_RST: Cannot get UI XML after tapping "
                          "Remote start")
                return False

            # Save post-tap XML for debugging
            try:
                with open("/share/debug_post_tap_xml.txt", "w") as f:
                    f.write(xml)
                log.info("UI_RST: Saved post-tap XML (%d bytes)",
                         len(xml))
            except Exception:
                pass

            # ── DRY RUN STOP ──
            # If dry_run, report what we see and stop before tapping
            # Start/Stop — this does NOT consume a remote start attempt.
            if dry_run:
                # Check what's on screen
                bs_start = self._find_ui_elements(xml, text="Start")
                bs_stop = self._find_ui_elements(xml, text="Stop")
                bs_second = self._find_ui_elements(
                    xml, resource_id="secondCommandTextView")
                bs_first = self._find_ui_elements(
                    xml, resource_id="firstCommandTextView")
                nav_check = self._find_ui_elements(
                    xml, resource_id="navigation_nav_graph")
                home_check = self._find_ui_elements(
                    xml, resource_id="home_nav_graph")

                result = {
                    "status": "dry_run_complete",
                    "bottom_sheet_start": bool(bs_start),
                    "bottom_sheet_stop": bool(bs_stop),
                    "secondCommandTextView": bool(bs_second),
                    "firstCommandTextView": bool(bs_first),
                    "on_nav_tab": bool(
                        nav_check and nav_check[0][3].get(
                            "selected") == "true"),
                    "on_home_tab": bool(
                        home_check and home_check[0][3].get(
                            "selected") == "true"),
                    "xml_length": len(xml),
                }
                log.info("UI_RST DRY RUN: %s", json.dumps(result))
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                    json.dumps(result), retain=False)
                return True

            # Check if a device pairing dialog appeared instead
            pairing_elems = self._find_ui_elements(xml, text="Accept")
            if pairing_elems:
                log.info("UI_RST: Device pairing dialog detected — tapping Accept")
                cx, cy = pairing_elems[0][0], pairing_elems[0][1]
                subprocess.run(["adb", "shell", "su", "-c",
                                f"input tap {cx} {cy}"],
                               capture_output=True, timeout=10)
                time.sleep(3)
                xml = self._dump_ui_xml()
                if not xml:
                    return False

            # Look for the action button (Start or Stop) in the
            # bottom sheet.  If the first attempt doesn't find it,
            # dismiss any VW dialog that may have appeared, re-tap
            # the remoteStartButton, and try again.
            #
            # IMPORTANT: on retries, search the XML that was dumped
            # right after the re-tap (end of previous iteration)
            # BEFORE dismissing dialogs — the dismiss + re-dump
            # adds ~10 seconds during which the bottom sheet can
            # auto-close.
            # action_elems may already be set by the quick-check
            # above; if so, skip the retry loop entirely.
            for bs_try in range(3):
                if action_elems:
                    break

                # On the first try, dismiss dialogs that may have
                # appeared between the tap and now. On retries the
                # xml is already fresh from the re-tap — search it
                # first, dismiss only if still not found.
                if bs_try == 0 and not imm_btn_clicked:
                    self._dismiss_vw_alert_dialogs()

                # First try resource IDs (more specific, avoids
                # substring matching "Start" inside "Remote start")
                rid = ("secondCommandTextView" if action == "Start"
                       else "firstCommandTextView")
                action_elems = self._find_ui_elements(
                    xml, resource_id=rid)
                if not action_elems:
                    # Fall back to text search but filter out the
                    # dashboard remoteStartButton (which contains
                    # "Remote start" and sits at Y~889).  Bottom
                    # sheet buttons are below Y=1000.
                    all_start = self._find_ui_elements(
                        xml, text=action)
                    action_elems = [
                        e for e in all_start if e[1] > 950]
                    if not action_elems and all_start:
                        log.warning(
                            "UI_RST: No '%s' button below Y=950 "
                            "— using first match at (%d,%d)",
                            action,
                            all_start[0][0], all_start[0][1])
                        action_elems = all_start

                if action_elems:
                    break

                # Log what IS on screen for diagnostics.
                # Use class_name to find all TextViews (text=""
                # is falsy and matches nothing).
                diag_texts = self._find_ui_elements(
                    xml, class_name="android.widget.TextView")
                key_labels = []
                for dt in diag_texts[:40]:
                    t = dt[3].get("text", "").strip()
                    if t and len(t) < 80:
                        key_labels.append(
                            f"'{t}' @({dt[0]},{dt[1]})")
                log.info("UI_RST: Bottom sheet not found "
                         "(try %d/3). On-screen text: %s",
                         bs_try + 1,
                         "; ".join(key_labels[:20]))

                if bs_try < 2:
                    # Dismiss any VW dialog that might be blocking
                    self._dismiss_vw_alert_dialogs()

                    # Re-tap remoteStartButton — the bottom sheet
                    # may not have opened on the first tap.
                    log.info("UI_RST: Re-tapping remoteStartButton "
                             "for bottom sheet (retry %d)...",
                             bs_try + 1)
                    # Re-find the button in case layout shifted
                    fresh_xml = self._dump_ui_xml()
                    if fresh_xml:
                        rs_btn = self._find_ui_elements(
                            fresh_xml,
                            resource_id="remoteStartButton")
                        if rs_btn:
                            cx, cy = rs_btn[0][0], rs_btn[0][1]
                            log.info(
                                "UI_RST: remoteStartButton at "
                                "(%d,%d)", cx, cy)
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         f"input tap {cx} {cy}"],
                        capture_output=True, timeout=10)
                    time.sleep(3)
                    xml = self._dump_ui_xml()
                    if not xml:
                        time.sleep(2)
                        xml = self._dump_ui_xml() or ""
                        continue

            if not action_elems:
                log.error("UI_RST: Cannot find '%s' button in "
                          "bottom sheet after 3 attempts", action)
                self._screencap()
                return False

            cx, cy = action_elems[0][0], action_elems[0][1]
            log.info("UI_RST: Tapping '%s' at (%d,%d)", action, cx, cy)
            subprocess.run(["adb", "shell", "su", "-c",
                            f"input tap {cx} {cy}"],
                           capture_output=True, timeout=10)
            time.sleep(5)

            # Step 6: Check result — dismiss system dialogs, check for
            # Accept dialog, SPIN entry, pairing form
            self._dismiss_system_dialogs()
            xml = self._dump_ui_xml()
            if xml:
                # Check for device pairing Accept dialog (appears after
                # Start tap when the phone needs to re-pair with the car)
                accept_elems = self._find_ui_elements(xml, text="Accept")
                if accept_elems:
                    log.info("UI_RST: Post-Start pairing Accept dialog "
                             "detected — tapping Accept at (%d,%d)",
                             accept_elems[0][0], accept_elems[0][1])
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         f"input tap {accept_elems[0][0]} {accept_elems[0][1]}"],
                        capture_output=True, timeout=10)
                    time.sleep(5)
                    # Re-dump XML after Accept to check for SPIN or result
                    xml = self._dump_ui_xml()
                    if not xml:
                        log.warning("UI_RST: No XML after Accept tap")
                        return False

                # If SPIN entry dialog appears, enter it
                spin_entered = self._enter_spin_if_present(xml)
                if spin_entered:
                    log.info("UI_RST: SPIN entered, waiting for confirmation...")
                    time.sleep(10)

                # Check for device pairing form (needs phone number)
                pairing_form = self._find_ui_elements(xml, text="Mobile number")
                if pairing_form:
                    log.warning("UI_RST: Device pairing form appeared — "
                                "pairing required before remote start")
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                        json.dumps({"status": "pairing_required",
                                    "msg": "Device pairing form appeared — "
                                           "manual completion needed"}),
                        retain=False)
                    self._screencap()
                    return False

            # Step 7: Wait for result and read status text from the app
            log.info("UI_RST: Waiting for result dialog...")
            time.sleep(8)
            self._dismiss_system_dialogs()
            result_xml = self._dump_ui_xml()
            result_msg = self._read_result_text(result_xml) if result_xml else ""

            if result_msg:
                log.info("UI_RST: Result text: '%s'", result_msg)
            else:
                log.warning("UI_RST: No result text captured from app "
                            "(xml=%d bytes)",
                            len(result_xml) if result_xml else 0)

            # Take final screencap for debugging
            self._screencap()

            # Check if the result indicates an error
            is_error = False
            if result_msg:
                error_keywords = ["unavailable", "not possible", "error",
                                  "failed", "fuel", "cannot", "unable"]
                is_error = any(kw in result_msg.lower() for kw in error_keywords)

            if is_error:
                log.warning("UI_RST: App reported error: %s", result_msg)
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                    json.dumps({"status": "error", "msg": result_msg}),
                    retain=False)
                return False

            log.info("═══ UI REMOTE %s FLOW COMPLETE ═══", action.upper())
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/{vid}/remote_start",
                json.dumps({"status": f"ui_{action.lower()}_completed",
                            "msg": result_msg or f"Remote {action.lower()} sent"}),
                retain=False)
            return True

        except Exception as e:
            log.error("UI_RST: Exception: %s", e, exc_info=True)
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/error",
                json.dumps({"error": "ui_rst_exception", "msg": str(e)}))
            return False
        finally:
            # ── RESTORE KEEPALIVE ──
            self._maintenance.clear()
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "off",
                               retain=True)
            log.info("UI_RST: Maintenance mode OFF (keepalive restored)")

    # ── ADB key persistence on phone ───────────────────────────────
    def _write_adb_heartbeat(self):
        """Write a timestamp to the phone so a watchdog script can detect
        when ADB stops working.  Best-effort; failures are debug-only."""
        try:
            subprocess.run(
                ['adb', 'shell',
                 "su -c 'date +%s' > /data/local/tmp/.adb_heartbeat"],
                capture_output=True, timeout=5)
        except Exception:
            pass

    def _persist_adb_key_on_phone(self):
        """Push ADB public key to phone's adb_keys file so auth survives
        reboots and adbd restarts.  Called after every successful reconnect."""
        try:
            pubkey = "/data/.android/adbkey.pub"
            if not os.path.exists(pubkey):
                log.warning("ADB_KEY_PERSIST: no public key at %s", pubkey)
                return
            r1 = subprocess.run(
                ["adb", "push", pubkey, "/data/local/tmp/adbkey.pub"],
                capture_output=True, timeout=10)
            if r1.returncode != 0:
                log.warning("ADB_KEY_PERSIST: push failed: %s",
                            r1.stderr.decode(errors="replace")[:200])
                return
            # adb joins its arguments into one line for the phone's shell, so
            # the whole command has to be quoted for su, or only "cat" runs as
            # root. adbkey.pub has no trailing newline: the echoes keep the key
            # on its own line.
            keys = "/data/misc/adb/adb_keys"
            script = (
                f"{{ echo; cat /data/local/tmp/adbkey.pub; echo; }} >> {keys} && "
                f"sort -u -o {keys} {keys} && "
                f"chmod 640 {keys} && chown system:shell {keys}")
            r2 = subprocess.run(
                ["adb", "shell", f"su -c '{script}'"],
                capture_output=True, text=True, timeout=15)
            if r2.returncode == 0:
                log.info("ADB_KEY_PERSIST: key persisted on phone "
                         "(survives reboots)")
            else:
                log.warning("ADB_KEY_PERSIST: shell cmd failed (rc=%d): %s",
                            r2.returncode, r2.stderr[:200])
        except Exception as e:
            log.warning("ADB_KEY_PERSIST: error: %s", e)

    # ── Wake the VW app to trigger token refresh ────────────────────
    def _adb_check(self):
        """Verify ADB can reach the phone. Returns True if device is online."""
        def _parse_devices(output):
            """Parse 'adb devices' output into categorized lists."""
            all_lines = [l for l in output.strip().splitlines()
                         if l and not l.startswith("List")]
            online = [l for l in all_lines if "\tdevice" in l]
            unauth = [l for l in all_lines if "unauthorized" in l]
            return online, unauth

        try:
            result = subprocess.run(
                ["adb", "devices"], capture_output=True, text=True, timeout=5,
            )
            online, unauth = _parse_devices(result.stdout)

            if online:
                log.debug("ADB: device(s) online: %s", online)
                self._write_adb_heartbeat()
                return True

            # ── Device present but unauthorized ──
            if unauth:
                log.warning("ADB: device present but UNAUTHORIZED — "
                            "approval needed on phone screen")
                # Wait a bit in case user is about to tap Allow
                for attempt in range(3):
                    time.sleep(5)
                    r = subprocess.run(
                        ["adb", "devices"], capture_output=True,
                        text=True, timeout=5)
                    online2, _ = _parse_devices(r.stdout)
                    if online2:
                        log.info("ADB: device authorized after %ds wait: %s",
                                 (attempt + 1) * 5, online2)
                        self._persist_adb_key_on_phone()
                        return True
                log.error("ADB: device still unauthorized after 15 s wait — "
                          "approve ADB debug prompt on phone")
                return False

            # ── No device at all — try reconnecting USB ──
            log.warning("ADB: no device found — running adb reconnect")
            subprocess.run(["adb", "kill-server"], capture_output=True, timeout=5)
            time.sleep(1)
            subprocess.run(["adb", "start-server"], capture_output=True, timeout=5)
            time.sleep(2)
            result2 = subprocess.run(
                ["adb", "devices"], capture_output=True, text=True, timeout=5,
            )
            online3, unauth3 = _parse_devices(result2.stdout)
            if online3:
                log.info("ADB: device reconnected: %s", online3)
                self._persist_adb_key_on_phone()
                return True
            if unauth3:
                log.error("ADB: device back but UNAUTHORIZED after "
                          "reconnect — approve ADB debug prompt on phone")
            else:
                log.error("ADB: still no device after reconnect")
            return False
        except Exception as e:
            log.error("ADB: device check failed: %s", e)
            return False

    def _adb_tap(self, x, y, label=""):
        """Send an ADB tap at specific coordinates.
        'input tap' hangs as shell user on Moto G Pure but works via su."""
        log.info("NAV: Tapping %s at (%d, %d)", label, x, y)

        # Method 1: input tap via su (root) — this bypasses the permission
        # issue that causes 'input tap' to hang as shell user
        try:
            result = subprocess.run(
                ["adb", "shell", "su", "-c",
                 f"input tap {x} {y}"],
                capture_output=True, timeout=10,
            )
            if result.returncode == 0:
                log.info("NAV: su input tap succeeded at (%d, %d)", x, y)
                return True
            log.warning("NAV: su input tap failed (rc=%d)", result.returncode)
        except subprocess.TimeoutExpired:
            log.warning("NAV: su input tap timed out — trying sendevent")
        except Exception as e:
            log.warning("NAV: su input tap error: %s", e)

        # Method 2: sendevent (raw touch events)
        try:
            # Find touchscreen device
            result = subprocess.run(
                ["adb", "shell", "cat", "/proc/bus/input/devices"],
                capture_output=True, text=True, timeout=5,
            )
            ts_dev = None
            dev_lines = result.stdout.split('\n')
            for i, line in enumerate(dev_lines):
                if 'touch' in line.lower():
                    for j in range(i, min(i + 10, len(dev_lines))):
                        if 'Handlers=' in dev_lines[j] and 'event' in dev_lines[j]:
                            import re as _re
                            m = _re.search(r'(event\d+)', dev_lines[j])
                            if m:
                                ts_dev = f"/dev/input/{m.group(1)}"
                                break
                    if ts_dev:
                        break

            if ts_dev:
                cmds = (
                    f"sendevent {ts_dev} 3 57 0;"
                    f"sendevent {ts_dev} 3 53 {x};"
                    f"sendevent {ts_dev} 3 54 {y};"
                    f"sendevent {ts_dev} 1 330 1;"
                    f"sendevent {ts_dev} 0 0 0;"
                    f"sleep 0.05;"
                    f"sendevent {ts_dev} 3 57 -1;"
                    f"sendevent {ts_dev} 1 330 0;"
                    f"sendevent {ts_dev} 0 0 0"
                )
                r = subprocess.run(
                    ["adb", "shell", f"su -c '{cmds}'"],
                    capture_output=True, timeout=10,
                )
                if r.returncode == 0:
                    log.info("NAV: sendevent tap succeeded at (%d, %d)", x, y)
                    return True
                log.warning("NAV: sendevent failed (rc=%d)", r.returncode)
        except Exception as e:
            log.warning("NAV: sendevent failed: %s", e)

        # Method 3: input tap via su (shell user hangs on Moto G Pure)
        try:
            result = subprocess.run(
                ["adb", "shell", "su", "-c", f"input tap {x} {y}"],
                capture_output=True, timeout=8,
            )
            return result.returncode == 0
        except subprocess.TimeoutExpired:
            log.error("NAV: All tap methods failed at (%d, %d)", x, y)
            return False

    def _adb_swipe(self, x1, y1, x2, y2, duration_ms=300, label=""):
        """Send an ADB swipe. Uses su to avoid hanging on Moto G Pure."""
        log.info("NAV: Swiping %s (%d,%d)->(%d,%d)", label, x1, y1, x2, y2)
        try:
            result = subprocess.run(
                ["adb", "shell", "su", "-c",
                 f"input swipe {x1} {y1} {x2} {y2} {duration_ms}"],
                capture_output=True, timeout=10,
            )
            return result.returncode == 0
        except Exception as e:
            log.warning("NAV: swipe failed: %s", e)
            return False

    def _navigate_to_vehicle(self, target_vid=None):
        """Navigate the VW app to trigger vehicle-scoped API calls.
        Uses uiautomator to inspect the actual screen before tapping.

        Handles three main screens:
          - ForcedGarageActivity: vehicle list — tap Atlas card
            (prefers Atlas over first card)
          - MainActivity (Home tab): vehicle dashboard — already good
          - MainActivity (Nav tab): wrong tab — switch to Home

        Always dismisses alert dialogs and interstitials first."""
        if not self._adb_check():
            log.error("NAV: Cannot navigate — ADB not connected")
            return False

        def _check_target():
            if not target_vid:
                return False
            return self._get_valid_token(target_vid, vehicle_only=True) is not None

        def _ensure_app_fg():
            """Make sure VW app is in foreground."""
            fg = self._get_foreground_activity()
            if VW_PACKAGE not in (fg or ''):
                log.info("NAV: App not in FG (%s) — relaunching",
                         fg[:40] if fg else 'none')
                try:
                    subprocess.run(
                        ["adb", "shell", "am", "start",
                         "-a", "android.intent.action.MAIN",
                         "-c", "android.intent.category.LAUNCHER",
                         VW_PACKAGE],
                        capture_output=True, timeout=10,
                    )
                    time.sleep(6)
                except Exception:
                    pass

        try:
            _ensure_app_fg()

            # Determine which screen we're on
            fg = self._get_foreground_activity() or ""
            on_garage = "ForcedGarageActivity" in fg
            on_main = "MainActivity" in fg

            # Dump UI to inspect what's on screen
            xml = self._dump_ui_xml()

            # Dismiss any blocking dialogs first
            if xml:
                self._dismiss_vw_alert_dialogs(xml=xml)
                self._dismiss_vw_interstitials(xml=xml)
                # Re-dump after dismissals in case the UI changed
                xml = self._dump_ui_xml()

            # v1.55.6: Check for PIN screen after launch/wake and
            # auto-enter S-PIN if present.  The PIN bottom sheet can
            # appear on any cold or warm launch, not just during
            # _auto_login, and blocks all further navigation until
            # it is handled.
            if xml:
                spin_entered = self._enter_spin_if_present(xml)
                if spin_entered:
                    log.info("NAV: S-PIN entered via auto-entry — "
                             "waiting for app to process...")
                    time.sleep(5)
                    xml = self._dump_ui_xml()
                    # Re-check foreground in case we moved screens
                    fg = self._get_foreground_activity() or ""
                    on_garage = "ForcedGarageActivity" in fg
                    on_main = "MainActivity" in fg

            # ── Garage screen: tap a vehicle card ──
            if on_garage and xml:
                log.info("NAV: On Garage — looking for vehicle cards")
                cards = self._find_ui_elements(
                    xml, resource_id="vehicleNameTextView")
                vins = []
                if cards:
                    vins = self._find_ui_elements(
                        xml, resource_id="vehicleVinTextView")
                else:
                    # Compose fallback: newer VW app has no resource IDs
                    log.info("NAV: No legacy resource IDs — "
                             "trying Compose detection")
                    cards, vins = self._find_compose_vehicle_cards(xml)

                if cards:
                    # If target_vid specified, try to find matching card
                    # Otherwise prefer Atlas card (not first card which
                    # is usually Buzz)
                    tap_card = cards[0]
                    if len(cards) > 1:
                        # Try to match target_vid first.  The cards show
                        # the VIN, and the garage data says which vehicle
                        # id that is.  (Up to v1.61.15 the vehicle id itself
                        # was looked for on the card, which never matched,
                        # so the Atlas was picked whatever the target.)
                        matched = False
                        if target_vid and vins:
                            target_vin = getattr(self, "_vehicle_vins", {}).get(target_vid)
                            for i, vin_elem in enumerate(vins):
                                vin_text = vin_elem[3].get("text", "")
                                if target_vin and target_vin in vin_text:
                                    if i < len(cards):
                                        tap_card = cards[i]
                                        matched = True
                                    break
                        # If no target_vid match, prefer Atlas card
                        if not matched:
                            for i, c in enumerate(cards):
                                ctext = c[3].get("text", "").lower()
                                if "atlas" in ctext:
                                    tap_card = c
                                    break
                    cx, cy = tap_card[0], tap_card[1]
                    card_name = tap_card[3].get("text", "?")
                    log.info("NAV: Tapping vehicle card '%s' at (%d,%d)",
                             card_name, cx, cy)
                    self._adb_tap(cx, cy, label=f"NAV-garage-{card_name}")
                    time.sleep(5)
                    if target_vid and _check_target():
                        log.info("NAV: Got target token from garage card")
                    return True
                else:
                    log.warning("NAV: On Garage but no vehicle cards found")

            # ── Main dashboard: ensure Home tab is active ──
            if on_main and xml:
                log.info("NAV: On MainActivity — checking tab state")
                # Find bottom nav items by content-desc. Other apps (e.g.
                # Google Home) have a "Home" tab too, so only accept VW's.
                def _vw_tabs(dump, desc):
                    return [e for e in self._find_ui_elements(
                                dump, content_desc=desc)
                            if e[3].get("package") == VW_PACKAGE]

                home_tab = _vw_tabs(xml, "Home")
                nav_tab = _vw_tabs(xml, "Navigation")

                # Active tab has clickable="false"
                home_active = (home_tab and
                               home_tab[0][3].get("clickable") == "false")
                nav_active = (nav_tab and
                              nav_tab[0][3].get("clickable") == "false")

                if home_active:
                    log.info("NAV: Home tab already active — good")
                    return True
                elif nav_active and home_tab:
                    # Switch from Nav to Home
                    cx, cy = home_tab[0][0], home_tab[0][1]
                    log.info("NAV: Nav tab active — switching to Home at (%d,%d)",
                             cx, cy)
                    self._adb_tap(cx, cy, label="NAV-switch-home")
                    time.sleep(3)
                    # Dismiss any dialogs that appear after tab switch
                    xml2 = self._dump_ui_xml()
                    if xml2:
                        self._dismiss_vw_alert_dialogs(xml=xml2)
                    return True
                elif home_tab:
                    # Unknown tab state — tap Home anyway
                    cx, cy = home_tab[0][0], home_tab[0][1]
                    log.info("NAV: Unknown tab state — tapping Home at (%d,%d)",
                             cx, cy)
                    self._adb_tap(cx, cy, label="NAV-tap-home")
                    time.sleep(3)
                    return True
                elif any(e[3].get("package") == VW_PACKAGE
                         and e[3].get("text") in VW_DASHBOARD_TEXTS
                         for t in VW_DASHBOARD_TEXTS
                         for e in self._find_ui_elements(xml, text=t)):
                    # The vehicle dashboard exposes no tab labels, so the
                    # tab lookup above finds nothing even though this is the
                    # screen we want. BACK here would close the app.
                    log.info("NAV: On the vehicle dashboard — good")
                    return True
                else:
                    # No bottom nav found — app is likely in a sub-screen
                    # (settings, pairing, full-screen dialog) that blocks
                    # normal dashboard API calls. Press BACK to escape.
                    log.warning("NAV: On MainActivity but no bottom nav found "
                                "— pressing BACK to escape sub-view")
                    self._nav_summaries = getattr(self, "_nav_summaries", 0) + 1
                    if self._nav_summaries <= 2:
                        self._log_ui_summary(xml, "no-nav")
                    subprocess.run(
                        ["adb", "shell", "su", "-c", "input keyevent BACK"],
                        capture_output=True, timeout=10)
                    time.sleep(3)
                    # BACK on the app's root screen closes it and exposes
                    # whatever is underneath. Bring VW back and stop there.
                    if VW_PACKAGE not in (self._get_foreground_activity() or ""):
                        log.warning("NAV: BACK left the VW app — relaunching")
                        subprocess.run(
                            ["adb", "shell", "am", "start",
                             "-a", "android.intent.action.MAIN",
                             "-c", "android.intent.category.LAUNCHER",
                             VW_PACKAGE],
                            capture_output=True, timeout=10)
                        time.sleep(5)
                        return True
                    # Check if we now have the bottom nav
                    xml2 = self._dump_ui_xml()
                    if xml2:
                        self._dismiss_vw_alert_dialogs(xml=xml2)
                        home2 = _vw_tabs(xml2, "Home")
                        if home2:
                            home2_active = home2[0][3].get("clickable") == "false"
                            if not home2_active:
                                cx, cy = home2[0][0], home2[0][1]
                                log.info("NAV: Found Home tab after BACK — "
                                         "tapping at (%d,%d)", cx, cy)
                                self._adb_tap(cx, cy, label="NAV-home-after-back")
                                time.sleep(3)
                            else:
                                log.info("NAV: Home tab active after BACK — good")
                            return True
                    # Still no nav — force restart the app
                    log.warning("NAV: Still no bottom nav after BACK — "
                                "force-restarting app")
                    subprocess.run(
                        ["adb", "shell", "am", "force-stop", VW_PACKAGE],
                        capture_output=True, timeout=10)
                    time.sleep(2)
                    subprocess.run(
                        ["adb", "shell", "am", "start",
                         "-a", "android.intent.action.MAIN",
                         "-c", "android.intent.category.LAUNCHER",
                         VW_PACKAGE],
                        capture_output=True, timeout=10)
                    time.sleep(8)
                    return True

            # ── Fallback: unknown screen ──
            if not xml:
                log.warning("NAV: Could not dump UI — blind tap as last resort")
                self._adb_tap(360, 600, label="NAV-blind-fallback")
                time.sleep(4)
                return True

            # If we're on some other VW activity, handle it
            if VW_PACKAGE in fg and not on_garage and not on_main:
                # ── EntryActivity is the splash/loading screen ──
                # It transitions to ForcedGarageActivity or MainActivity
                # on its own.  Pressing BACK kills it and creates an
                # infinite relaunch loop.  Wait for it to finish.
                if "EntryAc" in fg or "RoutingActivity" in fg:
                    act_name = "EntryActivity" if "EntryAc" in fg \
                        else "RoutingActivity"
                    log.info("NAV: On %s (startup screen) — "
                             "waiting for transition...", act_name)
                    for _wait in range(10):         # up to ~40s
                        time.sleep(4)
                        fg2 = self._get_foreground_activity() or ""
                        if "ForcedGarageActivity" in fg2 or \
                           "MainActivity" in fg2:
                            log.info("NAV: Splash transitioned to %s",
                                     fg2.split("/")[-1][:30])
                            self._entry_stuck_count = 0
                            return self._navigate_to_vehicle(
                                target_vid=target_vid)
                        if VW_PACKAGE not in fg2:
                            # App closed itself — relaunch
                            log.info("NAV: Splash disappeared — "
                                     "relaunching app")
                            break
                        if "EntryAc" not in fg2:
                            # Moved to some other activity
                            log.info("NAV: Splash moved to %s",
                                     fg2.split("/")[-1][:30])
                            return self._navigate_to_vehicle(
                                target_vid=target_vid)
                        # Every 3rd check, dump UI to see if there's
                        # a dialog/button we need to tap
                        if _wait % 3 == 2:
                            entry_xml = self._dump_ui_xml()
                            if entry_xml:
                                self._dismiss_vw_alert_dialogs(
                                    xml=entry_xml)
                                self._dismiss_vw_interstitials(
                                    xml=entry_xml)
                                # Look for common buttons
                                for btn_text in ("Log in", "OK",
                                                 "Continue",
                                                 "Accept", "Update",
                                                 "Later", "Skip",
                                                 "Not now", "Close"):
                                    btns = self._find_ui_elements(
                                        entry_xml, text=btn_text)
                                    if btns:
                                        bx, by = btns[0][0], btns[0][1]
                                        log.info(
                                            "NAV: Entry screen has "
                                            "'%s' button at (%d,%d) "
                                            "— tapping", btn_text,
                                            bx, by)
                                        self._adb_tap(
                                            bx, by,
                                            label="NAV-entry-btn")
                                        time.sleep(3)
                                        break
                                # Take a screencap for diagnostics
                                log.info("NAV: Entry screen UI check "
                                         "(attempt %d)", _wait + 1)
                                self._screencap()
                    else:
                        # Loop completed without break — splash stuck
                        self._entry_stuck_count += 1
                        log.warning(
                            "NAV: %s stuck (count=%d) — "
                            "force-restarting app",
                            act_name, self._entry_stuck_count)
                        # After 2 consecutive stuck cycles, escalate
                        # to PIF update + full app restart (never clear
                        # app data — that wipes vehicle pairings and
                        # the root cause is always PI failures, not
                        # OAuth corruption).
                        if self._entry_stuck_count >= 2:
                            stuck_n = self._entry_stuck_count
                            self._entry_stuck_count = 0
                            # v1.59.0: A stuck Entry screen is usually just a
                            # logged-out app, NOT PI loss.  Only update PIF when
                            # auto-login has failed repeatedly (the real PI-loss
                            # signal) — otherwise just restart, which re-triggers
                            # auto-login.  Never clear app data (wipes pairings).
                            if self._consecutive_login_failures >= 3:
                                log.warning(
                                    "NAV: %s stuck %d times AND %d login "
                                    "failures — updating PIF (possible PI "
                                    "loss) + full restart", act_name, stuck_n,
                                    self._consecutive_login_failures)
                                try:
                                    self._update_pif()
                                except Exception as e:
                                    log.warning(
                                        "NAV: PIF update failed: %s", e)
                                time.sleep(5)
                            else:
                                log.warning(
                                    "NAV: %s stuck %d times — full restart "
                                    "(login problem, not PI; login_failures=%d, "
                                    "skipping PIF update)", act_name, stuck_n,
                                    self._consecutive_login_failures)
                            # Full restart (force-stop + relaunch + Frida
                            # reattach) — preserves app data
                            threading.Thread(
                                target=self._wake_app_full_restart,
                                daemon=True).start()
                            return True
                    subprocess.run(
                        ["adb", "shell", "am", "force-stop", VW_PACKAGE],
                        capture_output=True, timeout=10)
                    time.sleep(2)
                    subprocess.run(
                        ["adb", "shell", "am", "start",
                         "-a", "android.intent.action.MAIN",
                         "-c", "android.intent.category.LAUNCHER",
                         VW_PACKAGE],
                        capture_output=True, timeout=10)
                    time.sleep(8)
                    return True

                # ── AzsCallbackActivity is the OIDC login WebView ──
                # Leave it alone — it's part of login/token exchange flow.
                # Set a flag so the keepalive loop doesn't force-restart
                # the app while the user is logging in.
                if "AzsCall" in fg:
                    self._last_login_screen_seen = datetime.now()  # v1.59.0: app is logged out / in login flow
                    if self._login_flow_active is None:
                        self._login_flow_active = datetime.now()
                        log.info("NAV: On AzsCallbackActivity (login flow) — "
                                 "waiting for login to complete (auto-login "
                                 "triggers after ~2.5 min if stuck)...")
                    else:
                        login_stuck_min = (
                            datetime.now() - self._login_flow_active
                        ).total_seconds() / 60
                        log.info("NAV: Still on AzsCallbackActivity — login "
                                 "flow stuck for %.1f min (auto-login "
                                 "triggers after ~2.5 min)", login_stuck_min)
                    time.sleep(15)
                    return True

                # ── Other unknown VW activities — press BACK ──
                log.info("NAV: On unknown VW activity (%s) — pressing BACK",
                         fg.split("/")[-1][:30] if "/" in fg else fg[-30:])
                subprocess.run(
                    ["adb", "shell", "su", "-c", "input keyevent BACK"],
                    capture_output=True, timeout=10)
                time.sleep(3)
                # Retry once after back
                fg2 = self._get_foreground_activity() or ""
                if "ForcedGarageActivity" in fg2 or "MainActivity" in fg2:
                    return self._navigate_to_vehicle(target_vid=target_vid)

            log.warning("NAV: Could not navigate to vehicle dashboard")
            self._screencap()
            return False

        except Exception as e:
            log.error("NAV: Navigation failed: %s", e)
            return False

    def _wake_screen(self):
        """Wake the screen and dismiss lock screen. Best effort.
        Moto G Pure display: 720x1600 pixels."""
        try:
            subprocess.run(
                ["adb", "shell", "su", "-c", "input keyevent KEYCODE_WAKEUP"],
                capture_output=True, timeout=10,
            )
            time.sleep(1)
        except Exception as e:
            log.warning("WAKE: screen wake failed (non-critical): %s", e)
        # Dismiss keyguard first (works without PIN/pattern)
        try:
            subprocess.run(
                ["adb", "shell", "su", "-c", "wm dismiss-keyguard"],
                capture_output=True, timeout=5,
            )
            time.sleep(1)
        except Exception:
            pass
        # Swipe up to unlock — coords for 720x1600 Moto G Pure
        try:
            subprocess.run(
                ["adb", "shell", "su", "-c", "input swipe 540 1800 540 600 300"],
                capture_output=True, timeout=10,
            )
            time.sleep(1)
        except Exception as e:
            log.warning("WAKE: lock screen swipe failed (non-critical): %s", e)
        # NOTE: Do NOT press KEYCODE_HOME here — it sends us to the
        # launcher and kicks the VW app out of foreground!

    def _frida_click_view(self, resource_id):
        """Use Frida to programmatically click a View by resource ID.

        Bypasses Android's enabled="false" check by calling
        performClick() directly on the View object from the UI thread.
        Returns True if the click was dispatched successfully.
        """
        if not self.session:
            log.warning("FRIDA_CLICK: No Frida session — cannot click %s",
                        resource_id)
            return False

        script_code = """
        Java.perform(function() {
            try {
                var ActivityThread = Java.use('android.app.ActivityThread');
                var app = ActivityThread.currentApplication();
                var pkg = app.getPackageName();
                var targetResName = '""" + resource_id + """';

                // Try getIdentifier first (fast path)
                var resId = app.getResources().getIdentifier(
                    targetResName, 'id', pkg);

                // Helper: recursively walk view hierarchy by resource name
                function findViewByResName(root, name) {
                    if (root === null) return null;
                    try {
                        var vid = root.getId();
                        if (vid !== -1) {
                            try {
                                var entry = root.getResources()
                                    .getResourceEntryName(vid);
                                if (entry === name) return root;
                            } catch(e) {}
                        }
                    } catch(e) {}
                    // Check if it's a ViewGroup with children
                    try {
                        var ViewGroup = Java.use('android.view.ViewGroup');
                        var vg = Java.cast(root, ViewGroup);
                        var count = vg.getChildCount();
                        for (var i = 0; i < count; i++) {
                            var found = findViewByResName(
                                vg.getChildAt(i), name);
                            if (found !== null) return found;
                        }
                    } catch(e) {}
                    return null;
                }

                var clicked = false;
                Java.choose('android.app.Activity', {
                    onMatch: function(act) {
                        if (clicked) return;
                        var view = null;

                        // Method 1: findViewById with resolved ID
                        if (resId !== 0) {
                            view = act.findViewById(resId);
                        }

                        // Method 2: walk the view hierarchy by
                        // resource entry name (works across modules)
                        if (view === null) {
                            try {
                                var decor = act.getWindow()
                                    .getDecorView();
                                view = findViewByResName(
                                    decor, targetResName);
                            } catch(e) {}
                        }

                        if (view !== null) {
                            Java.scheduleOnMainThread(function() {
                                // Enable the view first so performClick
                                // dispatches to the OnClickListener
                                view.setEnabled(true);
                                var result = view.performClick();
                                send({type: 'success',
                                      msg: 'performClick returned ' +
                                           result});
                            });
                            clicked = true;
                        }
                    },
                    onComplete: function() {
                        if (!clicked) {
                            send({type: 'error',
                                  msg: 'View not found in any Activity'});
                        }
                    }
                });
            } catch (e) {
                send({type: 'error', msg: 'Exception: ' + e.message});
            }
        });
        """

        result = {"done": False, "success": False, "msg": "timeout"}
        def _on_msg(message, _data):
            if message.get("type") == "send":
                payload = message["payload"]
                result["done"] = True
                result["success"] = payload.get("type") == "success"
                result["msg"] = payload.get("msg", "")

        try:
            click_script = self.session.create_script(script_code)
            click_script.on("message", _on_msg)
            click_script.load()

            # Wait up to 10s for callback
            for _ in range(20):
                if result["done"]:
                    break
                time.sleep(0.5)

            try:
                click_script.unload()
            except Exception:
                pass

            if result["success"]:
                log.info("FRIDA_CLICK: %s → %s", resource_id, result["msg"])
                return True
            else:
                log.warning("FRIDA_CLICK: %s → %s", resource_id,
                            result["msg"])
                return False
        except Exception as e:
            log.error("FRIDA_CLICK: Exception clicking %s: %s",
                      resource_id, e)
            return False

    def _frida_enable_view(self, resource_id):
        """Use Frida to enable a disabled view by walking the view hierarchy.

        Uses getResourceEntryName to match views — works even when
        getIdentifier fails (e.g. feature module resources).
        Returns True if the view was found and enabled.
        """
        if not self.session:
            return False

        script_code = """
        Java.perform(function() {
            try {
                var targetName = '""" + resource_id + """';

                function findAndEnable(root) {
                    if (root === null) return false;
                    try {
                        var vid = root.getId();
                        if (vid !== -1) {
                            try {
                                var entry = root.getResources()
                                    .getResourceEntryName(vid);
                                if (entry === targetName) {
                                    Java.scheduleOnMainThread(function() {
                                        root.setEnabled(true);
                                        root.setClickable(true);
                                        send({type: 'success',
                                              msg: 'Enabled ' + targetName});
                                    });
                                    return true;
                                }
                            } catch(e) {}
                        }
                    } catch(e) {}
                    try {
                        var ViewGroup = Java.use('android.view.ViewGroup');
                        var vg = Java.cast(root, ViewGroup);
                        for (var i = 0; i < vg.getChildCount(); i++) {
                            if (findAndEnable(vg.getChildAt(i)))
                                return true;
                        }
                    } catch(e) {}
                    return false;
                }

                var found = false;
                Java.choose('android.app.Activity', {
                    onMatch: function(act) {
                        if (found) return;
                        try {
                            var decor = act.getWindow().getDecorView();
                            found = findAndEnable(decor);
                        } catch(e) {}
                    },
                    onComplete: function() {
                        if (!found)
                            send({type: 'error',
                                  msg: 'View not found: ' + targetName});
                    }
                });
            } catch(e) {
                send({type: 'error', msg: 'Exception: ' + e.message});
            }
        });
        """

        result = {"done": False, "success": False}
        def _on_msg(message, _data):
            if message.get("type") == "send":
                payload = message["payload"]
                result["done"] = True
                result["success"] = payload.get("type") == "success"
                log.info("FRIDA_ENABLE: %s", payload.get("msg", ""))

        try:
            s = self.session.create_script(script_code)
            s.on("message", _on_msg)
            s.load()
            for _ in range(20):
                if result["done"]:
                    break
                time.sleep(0.5)
            try:
                s.unload()
            except Exception:
                pass
            return result["success"]
        except Exception as e:
            log.error("FRIDA_ENABLE: Exception: %s", e)
            return False

    def _frida_navigate_to(self, dest_name_hint):
        """Use Frida to navigate via NavController to a destination.

        Enumerates the NavController's graph destinations and navigates
        to the first one whose label or class name contains dest_name_hint
        (case-insensitive). This bypasses any button enabled/disabled state.

        Returns True if navigation was dispatched, False on error.
        """
        if not self.session:
            log.warning("FRIDA_NAV: No Frida session")
            return False

        hint_lower = dest_name_hint.lower()
        script_code = """
        Java.perform(function() {
            try {
                var ActivityThread = Java.use('android.app.ActivityThread');
                var app = ActivityThread.currentApplication();
                var pkg = app.getPackageName();

                // Find mainNavHostFragment resource ID
                var hostId = app.getResources().getIdentifier(
                    'mainNavHostFragment', 'id', pkg);

                // Try multiple Activity classes — new app may have
                // dropped FragmentActivity for ComponentActivity
                var actClasses = [
                    'androidx.fragment.app.FragmentActivity',
                    'androidx.activity.ComponentActivity',
                    'android.app.Activity'
                ];
                var found = false;

                function tryNav(activity) {
                    if (found) return;
                    try {
                        var fm;
                        try {
                            fm = activity.getSupportFragmentManager();
                        } catch(e) { return; }
                        var navHostFrag = fm.findFragmentById(hostId);
                        if (!navHostFrag) return;

                        var NavHostFragment = Java.use(
                            'androidx.navigation.fragment.NavHostFragment');
                        var navController = NavHostFragment
                            .findNavController(navHostFrag);
                        var graph = navController.getGraph();

                        var iter = graph.iterator();
                        var destinations = [];
                        var targetId = 0;
                        var targetLabel = '';

                        while (iter.hasNext()) {
                            var dest = iter.next();
                            var label = dest.getLabel();
                            var id = dest.getId();
                            var cls = dest.getClass().getName();
                            var labelStr = label ? label.toString() : '';
                            destinations.push({
                                id: id, label: labelStr, cls: cls
                            });
                            var combined = (labelStr + ' ' + cls)
                                .toLowerCase();
                            if (combined.indexOf('""" + hint_lower + """') >= 0
                                && targetId === 0) {
                                targetId = id;
                                targetLabel = labelStr || cls;
                            }
                        }

                        send({type: 'destinations',
                              msg: JSON.stringify(destinations)});

                        if (targetId !== 0) {
                            found = true;
                            Java.scheduleOnMainThread(function() {
                                try {
                                    navController.navigate(targetId);
                                    send({type: 'success',
                                          msg: 'Navigated to ' +
                                               targetLabel +
                                               ' (id=' + targetId + ')'});
                                } catch(e) {
                                    send({type: 'error',
                                          msg: 'navigate() failed: ' +
                                               e.message});
                                }
                            });
                        } else {
                            send({type: 'not_found',
                                  msg: 'No destination matching hint'});
                        }
                    } catch(e) {
                        send({type: 'error',
                              msg: 'Activity error: ' + e.message});
                    }
                }

                for (var i = 0; i < actClasses.length && !found; i++) {
                    try {
                        Java.choose(actClasses[i], {
                            onMatch: function(act) {
                                if (!found) tryNav(act);
                            },
                            onComplete: function() {}
                        });
                    } catch(e) {
                        // Class not found, try next
                    }
                }

                if (!found) {
                    send({type: 'error',
                          msg: 'No Activity with NavController found'});
                }
            } catch(e) {
                send({type: 'error', msg: 'Exception: ' + e.message});
            }
        });
        """

        results = {"done": False, "success": False, "msg": "timeout",
                    "destinations": None}

        def _on_msg(message, _data):
            if message.get("type") != "send":
                return
            payload = message["payload"]
            ptype = payload.get("type", "")
            if ptype == "destinations":
                results["destinations"] = payload.get("msg", "")
                log.info("FRIDA_NAV: destinations: %s",
                         results["destinations"][:500])
            elif ptype == "success":
                results["done"] = True
                results["success"] = True
                results["msg"] = payload.get("msg", "")
            elif ptype in ("error", "not_found"):
                results["done"] = True
                results["success"] = False
                results["msg"] = payload.get("msg", "")

        try:
            nav_script = self.session.create_script(script_code)
            nav_script.on("message", _on_msg)
            nav_script.load()

            for _ in range(30):  # 15s
                if results["done"]:
                    break
                time.sleep(0.5)

            try:
                nav_script.unload()
            except Exception:
                pass

            if results["success"]:
                log.info("FRIDA_NAV: %s", results["msg"])
                return True
            else:
                log.warning("FRIDA_NAV: %s", results["msg"])
                return False
        except Exception as e:
            log.error("FRIDA_NAV: Exception: %s", e)
            return False

    def _dismiss_system_dialogs(self, max_attempts=3):
        """Dismiss system crash dialogs (e.g. 'Media Storage keeps stopping').

        These dialogs appear randomly and block ALL touch events on the VW app.
        They must be dismissed before any UI automation can work.
        Returns True if a dialog was found and dismissed."""
        dismissed_any = False
        for attempt in range(max_attempts):
            xml = self._dump_ui_xml()
            if not xml:
                break
            # Look for crash dialog indicators
            elems = self._find_ui_elements(xml, text="Close app")
            if not elems:
                elems = self._find_ui_elements(xml, text="close app")
            if not elems:
                # Check for the alertTitle with "keeps stopping"
                import xml.etree.ElementTree as ET
                try:
                    root = ET.fromstring(xml)
                    has_crash = False
                    for node in root.iter("node"):
                        txt = node.attrib.get("text", "")
                        if "keeps stopping" in txt.lower():
                            has_crash = True
                            break
                    if not has_crash:
                        break  # No crash dialog found
                    # Try aerr_close button by resource-id
                    elems = self._find_ui_elements(xml, resource_id="aerr_close")
                except Exception:
                    break

            if elems:
                cx, cy, bounds, attrs = elems[0]
                log.info("DISMISS: Found crash dialog button at (%d,%d) — tapping",
                         cx, cy)
                subprocess.run(["adb", "shell", "su", "-c",
                                f"input tap {cx} {cy}"],
                               capture_output=True, timeout=10)
                dismissed_any = True
                time.sleep(2)  # Wait for dialog to close
            else:
                break
        if dismissed_any:
            log.info("DISMISS: Cleared %d system dialog(s)", attempt + 1)
        return dismissed_any

    def _dismiss_vw_alert_dialogs(self, xml=None, max_attempts=5):
        """Dismiss VW app AlertDialogs that block the dashboard.

        Known dialogs:
          - "Vehicle Location Unknown" with Dismiss button
          - "Accept pairing" prompts
          - Any AlertDialog with OK/Dismiss/Close buttons

        These appear as overlays (alertTitle + button3/button1) and prevent
        uiautomator from seeing the dashboard elements underneath.
        Returns True if any dialog was dismissed."""
        dismissed_any = False
        for attempt in range(max_attempts):
            if not xml:
                xml = self._dump_ui_xml()
            if not xml:
                break

            import xml.etree.ElementTree as ET
            try:
                root = ET.fromstring(xml)
            except Exception:
                break

            # Look for AlertDialog indicators: alertTitle resource-id
            has_alert = False
            alert_title = ""
            for node in root.iter("node"):
                rid = node.attrib.get("resource-id", "")
                if "alertTitle" in rid:
                    has_alert = True
                    alert_title = node.attrib.get("text", "")
                    break

            if not has_alert:
                break

            log.info("VW_DIALOG: Found alert dialog: '%s' (attempt %d)",
                     alert_title, attempt + 1)

            # Try to find dismiss/ok/close buttons (button3, button1, button2)
            dismiss_btn = None
            for btn_rid in ["button3", "button1", "button2"]:
                elems = self._find_ui_elements(xml, resource_id=btn_rid)
                if elems:
                    dismiss_btn = elems[0]
                    break
            if not dismiss_btn:
                # Try by text
                for btn_text in ["Dismiss", "OK", "Close", "Cancel",
                                 "Got it", "Accept"]:
                    elems = self._find_ui_elements(xml, text=btn_text)
                    if elems:
                        dismiss_btn = elems[0]
                        break

            if dismiss_btn:
                cx, cy = dismiss_btn[0], dismiss_btn[1]
                log.info("VW_DIALOG: Tapping dismiss button at (%d,%d)", cx, cy)
                subprocess.run(["adb", "shell", "su", "-c",
                                f"input tap {cx} {cy}"],
                               capture_output=True, timeout=10)
                dismissed_any = True
                time.sleep(2)
            else:
                # No dismiss button found — try BACK key
                log.info("VW_DIALOG: No dismiss button — pressing BACK")
                subprocess.run(["adb", "shell", "su", "-c",
                                "input keyevent BACK"],
                               capture_output=True, timeout=10)
                dismissed_any = True
                time.sleep(2)

            xml = None  # Force fresh dump next iteration

        if dismissed_any:
            log.info("VW_DIALOG: Dismissed %d alert dialog(s)", attempt + 1)
        return dismissed_any


    def _dismiss_pin_dialog(self, xml=None):
        """v1.53.17: Dismiss the VW app PIN entry bottom sheet.

        On cold launch the VW app sometimes shows a 'Enter PIN' bottom
        sheet that covers the entire dashboard, preventing vehicle
        detection and button access.  Detect it by the
        title_pin_management or pin_entry resource-id and tap Cancel
        to dismiss.  Returns True if a PIN dialog was found and
        dismissed."""
        if not xml:
            xml = self._dump_ui_xml()
        if not xml:
            return False

        # Check for PIN dialog indicators
        has_pin_title = bool(self._find_ui_elements(
            xml, resource_id="title_pin_management"))
        has_pin_entry = bool(self._find_ui_elements(
            xml, resource_id="pin_entry"))

        # Also check for subtitle text as backup
        has_pin_subtitle = bool(self._find_ui_elements(
            xml, resource_id="subtitle_pin_desc"))

        if not (has_pin_title or has_pin_entry or has_pin_subtitle):
            return False

        log.info("PIN_DISMISS: PIN entry bottom sheet detected "
                 "(title=%s entry=%s subtitle=%s) — dismissing",
                 has_pin_title, has_pin_entry, has_pin_subtitle)

        # Strategy 1: Tap the Cancel button (most reliable)
        cancel_btn = self._find_ui_elements(
            xml, resource_id="button_cancel")
        if cancel_btn:
            cx, cy = cancel_btn[0][0], cancel_btn[0][1]
            log.info("PIN_DISMISS: Tapping Cancel button at (%d,%d)",
                     cx, cy)
            subprocess.run(
                ["adb", "shell", "su", "-c",
                 f"input tap {cx} {cy}"],
                capture_output=True, timeout=10)
            time.sleep(2)
        else:
            # Strategy 2: Tap Cancel by text
            cancel_text = self._find_ui_elements(xml, text="Cancel")
            if cancel_text:
                cx, cy = cancel_text[0][0], cancel_text[0][1]
                log.info("PIN_DISMISS: Tapping 'Cancel' text at "
                         "(%d,%d)", cx, cy)
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     f"input tap {cx} {cy}"],
                    capture_output=True, timeout=10)
                time.sleep(2)
            else:
                # Strategy 3: Tap outside the bottom sheet to dismiss
                # The bottom sheet starts at y~984, so tap above it
                log.info("PIN_DISMISS: No Cancel button found — "
                         "tapping outside bottom sheet at (540, 500)")
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "input tap 540 500"],
                    capture_output=True, timeout=10)
                time.sleep(2)

        # Verify dismissal
        verify_xml = self._dump_ui_xml()
        if verify_xml:
            still_has_pin = bool(self._find_ui_elements(
                verify_xml, resource_id="title_pin_management"))
            if still_has_pin:
                log.warning("PIN_DISMISS: PIN dialog still present "
                            "after first dismiss — pressing BACK")
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "input keyevent BACK"],
                    capture_output=True, timeout=10)
                time.sleep(2)
                # One more check
                verify_xml2 = self._dump_ui_xml()
                if verify_xml2 and self._find_ui_elements(
                        verify_xml2,
                        resource_id="title_pin_management"):
                    log.error("PIN_DISMISS: PIN dialog persists "
                              "after Cancel + BACK — may need to "
                              "force-restart app")
                    return False
            else:
                log.info("PIN_DISMISS: PIN dialog dismissed "
                         "successfully")
        return True

    def _dismiss_vw_interstitials(self, xml=None, max_attempts=3):
        """Dismiss VW app interstitial pages (maintenance notices, announcements).

        These are full-screen pages within the VW app that block the vehicle
        dashboard. They typically have a back arrow at the top and text like
        'Scheduled App Maintenance'. Pressing BACK dismisses them.

        Returns True if an interstitial was found and dismissed."""
        dismissed_any = False
        interstitial_keywords = [
            "maintenance", "scheduled app", "scheduled downtime",
            "temporarily unavailable", "service interruption",
            "we'll be right back", "under maintenance",
            "app update required", "planned outage",
        ]
        for attempt in range(max_attempts):
            if not xml:
                xml = self._dump_ui_xml()
            if not xml:
                break

            import xml.etree.ElementTree as ET
            try:
                root = ET.fromstring(xml)
                found_interstitial = False
                for node in root.iter("node"):
                    txt = node.attrib.get("text", "").lower()
                    if any(kw in txt for kw in interstitial_keywords):
                        log.info("VW_INTERSTITIAL: Detected interstitial text: '%s'",
                                 node.attrib.get("text", ""))
                        found_interstitial = True
                        break
                if not found_interstitial:
                    break
            except Exception:
                break

            # Dismiss by pressing BACK — this exits the interstitial page
            log.info("VW_INTERSTITIAL: Pressing BACK to dismiss (attempt %d)...",
                     attempt + 1)
            subprocess.run(["adb", "shell", "su", "-c", "input keyevent BACK"],
                           capture_output=True, timeout=10)
            dismissed_any = True
            time.sleep(3)
            xml = None  # Force fresh dump on next iteration

        if dismissed_any:
            log.info("VW_INTERSTITIAL: Dismissed interstitial page(s)")
        return dismissed_any

    def _get_foreground_activity(self):
        """Get the current foreground activity name."""
        try:
            r = subprocess.run(
                ["adb", "shell", "dumpsys", "activity", "activities"],
                capture_output=True, text=True, timeout=10,
            )
            for line in r.stdout.split('\n'):
                if 'mResumedActivity' in line or 'topResumedActivity' in line:
                    return line.strip()
            return "unknown"
        except Exception:
            return "error"

    def _wake_app(self, target_vid=None):
        """Get VW app to a vehicle dashboard for vehicle-scoped tokens.
        Strategy:
          1. Try navigating the already-running app first (no force-stop).
             Force-stopping + relaunching causes white screen on Moto G Pure.
          2. Only force-stop if the app isn't in the foreground."""
        if not self._adb_check():
            log.error("WAKE: Cannot wake app — ADB not connected")
            return

        self._wake_screen()

        # Check if VW app is already running in foreground
        fg = self._get_foreground_activity()
        log.info("WAKE: Foreground activity: %s", fg)

        vw_in_fg = VW_PACKAGE in fg if fg else False

        if not vw_in_fg:
            log.info("WAKE: VW app not in foreground — launching...")
            try:
                subprocess.run(
                    ["adb", "shell", "am", "start",
                     "-a", "android.intent.action.MAIN",
                     "-c", "android.intent.category.LAUNCHER",
                     VW_PACKAGE],
                    capture_output=True, timeout=10,
                )
                time.sleep(10)
            except Exception as e:
                log.error("WAKE: Failed to launch VW app: %s", e)
                return
        else:
            log.info("WAKE: VW app already in foreground")

        log.info("WAKE: Attempting navigation on running app...")
        time.sleep(3)
        self._navigate_to_vehicle(target_vid=target_vid)

    def _disable_autofill(self):
        """Disable Google Autofill & Credential Manager on the phone.

        Their popups appear after GMS data clear and block the VW OIDC
        login redirect, causing 401 failures. This persists across
        reboots but we re-apply defensively on every wake cycle.
        """
        for setting in ("autofill_service", "credential_service"):
            try:
                subprocess.run(
                    ["adb", "shell", "settings", "put", "secure",
                     setting, "none"],
                    capture_output=True, text=True, timeout=10)
            except Exception:
                pass

    def _wake_app_full_restart(self, target_vid=None):
        """Full force-stop + relaunch cycle. Called if light wake didn't
        produce vehicle-scoped tokens. Gives the app more time to render
        before Frida re-attach."""
        # Respect maintenance/pause — don't touch the phone when paused,
        # UNLESS called from starvation recovery (which manages its own
        # maintenance state).
        if (self._maintenance.is_set()
                and not getattr(self, '_starvation_recovery_active', False)):
            log.info("WAKE: maintenance mode active — skipping full restart")
            return

        if not self._adb_check():
            log.error("WAKE: Cannot wake app — ADB not connected")
            return

        self._wake_screen()
        self._disable_autofill()

        log.info("WAKE: Full restart — force-stopping VW app...")
        try:
            subprocess.run(
                ["adb", "shell", "am", "force-stop", VW_PACKAGE],
                capture_output=True, timeout=10,
            )
            time.sleep(3)
            log.info("WAKE: Relaunching VW app...")
            subprocess.run(
                ["adb", "shell", "am", "start",
                 "-a", "android.intent.action.MAIN",
                 "-c", "android.intent.category.LAUNCHER",
                 VW_PACKAGE],
                capture_output=True, timeout=10,
            )
        except Exception as e:
            log.error("WAKE: Failed to restart VW app: %s", e)
            return

        log.info("WAKE: Waiting 12s for React Native to init before Frida attach...")
        time.sleep(12)
        try:
            self._attach_frida_safe(timeout=60)
        except Exception as e:
            log.error("WAKE: Failed to reattach Frida: %s", e)

        log.info("WAKE: Waiting 20s for vehicle cards to render...")
        time.sleep(20)
        self._navigate_to_vehicle(target_vid=target_vid)

    def _screencap(self):
        """Take a screenshot of the phone and save to /share/ for debugging."""
        try:
            log.info("SCREENCAP: Taking screenshot...")

            # Wake screen first — screencap hangs on some devices when display is off
            self._wake_screen()
            time.sleep(1)

            # Method 1: Use su for screencap (more reliable on rooted phones)
            r1 = subprocess.run(
                ["adb", "shell", "su", "-c", "screencap -p /data/local/tmp/vw_screen.png"],
                capture_output=True, text=True, timeout=30,
            )
            log.info("SCREENCAP: capture rc=%d stdout=%s stderr=%s",
                     r1.returncode, r1.stdout.strip()[:100], r1.stderr.strip()[:100])

            # Pull with verbose output
            r2 = subprocess.run(
                ["adb", "pull", "/data/local/tmp/vw_screen.png", "/share/vw_screen.png"],
                capture_output=True, text=True, timeout=15,
            )
            log.info("SCREENCAP: pull rc=%d stdout=%s stderr=%s",
                     r2.returncode, r2.stdout.strip()[:100], r2.stderr.strip()[:100])

            # Check if file exists and its size
            import os
            if os.path.exists("/share/vw_screen.png"):
                sz = os.path.getsize("/share/vw_screen.png")
                log.info("SCREENCAP: File exists, size=%d bytes", sz)
            else:
                log.error("SCREENCAP: File NOT created at /share/vw_screen.png")
                # Fallback: try piping screencap directly
                log.info("SCREENCAP: Trying pipe method...")
                r3 = subprocess.run(
                    ["adb", "exec-out", "su", "-c", "screencap -p"],
                    capture_output=True, timeout=30,
                )
                if r3.stdout and len(r3.stdout) > 1000:
                    with open("/share/vw_screen.png", "wb") as f:
                        f.write(r3.stdout)
                    log.info("SCREENCAP: Pipe method saved %d bytes", len(r3.stdout))
                else:
                    log.error("SCREENCAP: Pipe method failed (got %d bytes)", len(r3.stdout) if r3.stdout else 0)

            # Log the current activity for context
            fg = self._get_foreground_activity()
            log.info("SCREENCAP: Current foreground: %s", fg)

            if os.path.exists("/share/vw_screen.png"):
                sz = os.path.getsize("/share/vw_screen.png")
                # Base64 encode + HTML viewer for ingress proxy
                import base64
                try:
                    with open("/share/vw_screen.png", "rb") as f:
                        b64 = base64.b64encode(f.read()).decode()
                    with open("/share/vw_screen_b64.txt", "w") as f:
                        f.write(b64)
                    # Write HTML viewer with embedded image
                    html = (
                        '<!DOCTYPE html><html><head><meta charset="utf-8">'
                        '<title>Phone Screen</title>'
                        '<style>body{margin:0;background:#111;display:flex;'
                        'justify-content:center;align-items:flex-start;min-height:100vh}'
                        'img{max-height:100vh;width:auto}</style></head>'
                        f'<body><img src="data:image/png;base64,{b64}"/>'
                        '</body></html>'
                    )
                    with open("/share/vw_screen.html", "w") as f:
                        f.write(html)
                    log.info("SCREENCAP: Base64+HTML written (%d chars)", len(b64))
                except Exception as be:
                    log.error("SCREENCAP: Base64 encode failed: %s", be)
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/screencap",
                    json.dumps({"status": "saved", "path": "/share/vw_screen.png",
                                "size": sz, "b64_path": "/share/vw_screen_b64.txt"}),
                )
            else:
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/screencap",
                    json.dumps({"status": "error", "msg": "File not created"}),
                )
        except Exception as e:
            log.error("SCREENCAP: Failed: %s", e)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/screencap",
                json.dumps({"status": "error", "msg": str(e)}),
            )

    def _dump_ui(self):
        """Dump phone UI info via multiple methods for debugging.
        Combines dumpsys, Frida SharedPrefs, and RN module enumeration."""
        try:
            log.info("DUMP_UI: Starting comprehensive UI dump...")

            # 1. dumpsys activity top — shows current activity view hierarchy
            try:
                r = subprocess.run(
                    ["adb", "shell", "dumpsys", "activity", "top"],
                    capture_output=True, text=True, timeout=15,
                )
                # Extract just the top activity section
                lines = r.stdout.split('\n')
                relevant = []
                capture = False
                for line in lines:
                    if 'ACTIVITY' in line and 'com.vw' in line:
                        capture = True
                    if capture:
                        relevant.append(line)
                    if capture and len(relevant) > 60:
                        break
                for line in relevant[:40]:
                    log.info("DUMP_UI activity: %s", line.rstrip()[:200])
            except Exception as e:
                log.warning("DUMP_UI: dumpsys activity top failed: %s", e)

            # 2. dumpsys window — shows window dimensions and layout
            try:
                r = subprocess.run(
                    ["adb", "shell", "dumpsys", "window", "windows"],
                    capture_output=True, text=True, timeout=15,
                )
                for line in r.stdout.split('\n'):
                    if 'com.vw' in line or 'mFrame' in line or 'mContaining' in line:
                        log.info("DUMP_UI window: %s", line.strip()[:200])
            except Exception as e:
                log.warning("DUMP_UI: dumpsys window failed: %s", e)

            # 3. Frida SharedPreferences — find vehicle selection state
            if self.script:
                try:
                    # List all prefs files
                    prefs_list = self._rpc("read_shared_prefs", "")
                    prefs_data = json.loads(prefs_list)
                    log.info("DUMP_UI prefs files: %s", json.dumps(prefs_data.get("files", []))[:500])

                    # Read each prefs file looking for vehicle-related keys
                    for pf in prefs_data.get("files", []):
                        pname = pf.replace(".xml", "")
                        try:
                            pdata = self.script.exports_sync.read_shared_prefs(pname)
                            pd = json.loads(pdata)
                            entries = pd.get("entries", {})
                            # Look for vehicle-related keys
                            for k, v in entries.items():
                                kl = k.lower()
                                if any(term in kl for term in ["vehicle", "car", "vin", "garage",
                                        "selected", "default", "current", "active", "atlas", "buzz"]):
                                    log.info("DUMP_UI pref [%s] %s = %s", pname, k, str(v)[:200])
                        except Exception as e2:
                            log.debug("DUMP_UI: prefs read %s failed: %s", pname, e2)
                except Exception as e:
                    log.warning("DUMP_UI: SharedPrefs read failed: %s", e)

                # 4. React Native module enumeration
                try:
                    rn_info = self.script.exports_sync.eval_react_native("")
                    rn_data = json.loads(rn_info)
                    log.info("DUMP_UI RN modules: %s", json.dumps(rn_data)[:500])
                except Exception as e:
                    log.warning("DUMP_UI: RN module enum failed: %s", e)
            else:
                log.warning("DUMP_UI: No Frida script — skipping SharedPrefs and RN dump")

            # 5. Foreground activity
            fg = self._get_foreground_activity()
            log.info("DUMP_UI: Foreground: %s", fg)

            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/ui_dump",
                json.dumps({"status": "ok", "msg": "See addon logs for full dump"}),
            )

        except Exception as e:
            log.error("DUMP_UI: Failed: %s", e)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/ui_dump",
                json.dumps({"status": "error", "msg": str(e)}),
            )

    # ── Helper: run a command via adb shell + su ──
    def _adb_su(self, cmd, timeout=15):
        """Run a command as root via adb. Properly quotes for su -c."""
        # Pass entire su command as one string so adb shell's sh keeps it intact
        r = subprocess.run(
            ["adb", "shell", f"su -c '{cmd}'"],
            capture_output=True, text=True, timeout=timeout,
        )
        return r

    def _dump_rn_storage(self):
        """Dump React Native AsyncStorage (SQLite DB) for vehicle data discovery.
        Phone has no sqlite3, so we pull DB files and query locally with Python."""
        import sqlite3 as pysqlite
        try:
            log.info("RN_STORAGE: Reading AsyncStorage database...")
            remote_db_dir = f"/data/data/{VW_PACKAGE}/databases"
            local_tmp = "/tmp/vw_db_dump"
            os.makedirs(local_tmp, exist_ok=True)

            # 1. List all databases on phone
            r = self._adb_su(f"ls -la {remote_db_dir}/")
            log.info("RN_STORAGE: databases dir:\n%s", r.stdout.strip()[:1000])

            # 2. Pull RKStorage to local and query with Python sqlite3
            # Copy from app-private dir to /data/local/tmp first (adb pull needs accessible path)
            self._adb_su(f"cp {remote_db_dir}/RKStorage /data/local/tmp/RKStorage")
            self._adb_su(f"chmod 644 /data/local/tmp/RKStorage")
            r = subprocess.run(
                ["adb", "pull", "/data/local/tmp/RKStorage", f"{local_tmp}/RKStorage"],
                capture_output=True, text=True, timeout=15,
            )
            log.info("RN_STORAGE: pull RKStorage: %s %s", r.stdout.strip(), r.stderr.strip())

            rk_path = f"{local_tmp}/RKStorage"
            if os.path.exists(rk_path) and os.path.getsize(rk_path) > 0:
                conn = pysqlite.connect(rk_path)
                cur = conn.cursor()

                # List tables
                cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = [row[0] for row in cur.fetchall()]
                log.info("RN_STORAGE: RKStorage tables: %s", tables)

                for table in tables:
                    cur.execute(f"SELECT * FROM [{table}] LIMIT 100")
                    cols = [d[0] for d in cur.description]
                    rows = cur.fetchall()
                    log.info("RN_STORAGE: [%s] cols=%s, %d rows", table, cols, len(rows))
                    for row in rows:
                        # Truncate values for logging
                        row_str = " | ".join(str(v)[:200] for v in row)
                        log.info("RN_STORAGE: [%s] %s", table, row_str[:400])

                conn.close()
            else:
                log.warning("RN_STORAGE: RKStorage pull failed or empty")

            # 3. Also pull any other .db files
            db_files = r.stdout.strip() if r else ""
            for line in (self._adb_su(f"ls {remote_db_dir}/").stdout or "").split():
                fname = line.strip()
                if fname and fname != "RKStorage" and not fname.endswith("-journal") and not fname.endswith("-wal"):
                    self._adb_su(f"cp {remote_db_dir}/{fname} /data/local/tmp/{fname}")
                    self._adb_su(f"chmod 644 /data/local/tmp/{fname}")
                    r2 = subprocess.run(
                        ["adb", "pull", f"/data/local/tmp/{fname}", f"{local_tmp}/{fname}"],
                        capture_output=True, text=True, timeout=15,
                    )
                    local_path = f"{local_tmp}/{fname}"
                    if os.path.exists(local_path) and os.path.getsize(local_path) > 100:
                        try:
                            conn = pysqlite.connect(local_path)
                            cur = conn.cursor()
                            cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
                            db_tables = [r[0] for r in cur.fetchall()]
                            log.info("RN_STORAGE: [%s] tables: %s", fname, db_tables)
                            # Search for vehicle-related data
                            for t in db_tables:
                                try:
                                    cur.execute(f"SELECT * FROM [{t}] LIMIT 5")
                                    sample = cur.fetchall()
                                    if sample:
                                        cols = [d[0] for d in cur.description]
                                        log.info("RN_STORAGE: [%s.%s] cols=%s sample=%s",
                                                 fname, t, cols, str(sample[0])[:200])
                                except Exception:
                                    pass
                            conn.close()
                        except Exception as e:
                            log.debug("RN_STORAGE: %s not a valid DB: %s", fname, e)

            # 4. Grep SharedPreferences XML files for vehicle IDs
            r = self._adb_su(f"ls /data/data/{VW_PACKAGE}/shared_prefs/")
            prefs_files = r.stdout.strip().split() if r.stdout.strip() else []
            log.info("RN_STORAGE: SharedPrefs files: %s", prefs_files[:20])

            for pf in prefs_files[:15]:
                pf = pf.strip()
                if not pf:
                    continue
                self._adb_su(f"cp /data/data/{VW_PACKAGE}/shared_prefs/{pf} /data/local/tmp/{pf}")
                r2 = subprocess.run(
                    ["adb", "pull", f"/data/local/tmp/{pf}", f"{local_tmp}/{pf}"],
                    capture_output=True, text=True, timeout=10,
                )
                local_pf = f"{local_tmp}/{pf}"
                if os.path.exists(local_pf):
                    with open(local_pf, "r", errors="replace") as f:
                        content = f.read()
                    # Check for vehicle-related content
                    keywords = ["90bf07c5", "702b3cc5", "vehicle", "garage",
                                "selected", "vin", "atlas", "buzz"]
                    hits = [kw for kw in keywords if kw.lower() in content.lower()]
                    if hits:
                        log.info("RN_STORAGE: MATCH [%s] keywords=%s content=%s",
                                 pf, hits, content[:500])
                    else:
                        log.debug("RN_STORAGE: [%s] no vehicle keywords (%d bytes)",
                                  pf, len(content))

            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/rn_storage",
                json.dumps({"status": "ok", "msg": "See addon logs for results"}),
            )
        except Exception as e:
            log.error("RN_STORAGE: Failed: %s", e)

    def _vehicle_search_words(self, *extra, vins=True):
        """What the diagnostics look for in the app's files: the short ids
        of the cars the app has listed, their VINs (unless vins=False), and
        `extra`.  Only words of plain letters, digits, _ and - that start
        with a letter or a digit are kept, because they go into a shell
        command that runs as root on the phone."""
        with self._lock:
            words = {vid[:8] for vid in self.vehicle_ids}
            if vins:
                words |= set(getattr(self, "_vehicle_vins", {}).values())
        words |= set(extra)
        return sorted(w for w in words
                      if isinstance(w, str)
                      and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{1,39}", w))

    def _deep_data_explore(self):
        """Deep scan of VW app data directory to find vehicle selection storage.
        Checks DataStore, files/, cache/, and APK manifest intent filters."""
        try:
            log.info("DEEP_EXPLORE: Scanning VW app data directory...")
            pkg = VW_PACKAGE

            # 1. Full directory tree of app data
            r = self._adb_su(f"find /data/data/{pkg}/ -maxdepth 3 -type f 2>/dev/null | head -200")
            log.info("DEEP_EXPLORE: File tree:\n%s", (r.stdout or "")[:3000])

            # 2. Check files/datastore/ (Jetpack DataStore - modern prefs)
            r = self._adb_su(f"ls -la /data/data/{pkg}/files/datastore/ 2>/dev/null")
            ds_out = (r.stdout or "").strip()
            log.info("DEEP_EXPLORE: DataStore dir: %s", ds_out[:500] if ds_out else "NOT FOUND")

            if ds_out and "No such file" not in ds_out:
                for line in ds_out.split("\n"):
                    fname = line.strip().split()[-1] if line.strip() else ""
                    if fname and not fname.startswith(".") and fname != "datastore":
                        self._adb_su(f"cp /data/data/{pkg}/files/datastore/{fname} /data/local/tmp/ds_{fname}")
                        self._adb_su(f"chmod 644 /data/local/tmp/ds_{fname}")
                        # Try reading as text (preferences DataStore is XML-like)
                        r2 = self._adb_su(f"cat /data/local/tmp/ds_{fname} 2>/dev/null | strings | head -50")
                        log.info("DEEP_EXPLORE: DataStore [%s] strings:\n%s",
                                 fname, (r2.stdout or "")[:1000])

            # 3. Check files/ directory for vehicle-related files
            r = self._adb_su(f"ls -la /data/data/{pkg}/files/ 2>/dev/null")
            log.info("DEEP_EXPLORE: files/ dir: %s", (r.stdout or "")[:1000])

            # Search for vehicle keywords in all files under files/
            words = "\\|".join(self._vehicle_search_words(
                "atlas", "selected_vehicle", "garage_order"))
            r = self._adb_su(
                f"grep -rl '{words}' "
                f"/data/data/{pkg}/files/ 2>/dev/null | head -20")
            grep_hits = (r.stdout or "").strip()
            if grep_hits:
                log.info("DEEP_EXPLORE: Vehicle keyword HITS in files/:\n%s", grep_hits)
                for hit_file in grep_hits.split("\n")[:5]:
                    hit_file = hit_file.strip()
                    if hit_file:
                        r3 = self._adb_su(f"strings {hit_file} 2>/dev/null | head -30")
                        log.info("DEEP_EXPLORE: [%s] content:\n%s",
                                 hit_file, (r3.stdout or "")[:1000])
            else:
                log.info("DEEP_EXPLORE: No vehicle keyword hits in files/")

            # 4. Check cache/ for vehicle data
            words = "\\|".join(self._vehicle_search_words(
                "atlas", "selected_vehicle", vins=False))
            r = self._adb_su(
                f"grep -rl '{words}' "
                f"/data/data/{pkg}/cache/ 2>/dev/null | head -10")
            cache_hits = (r.stdout or "").strip()
            if cache_hits:
                log.info("DEEP_EXPLORE: Vehicle keyword HITS in cache/:\n%s", cache_hits)
            else:
                log.info("DEEP_EXPLORE: No vehicle keyword hits in cache/")

            # 5. Check for encrypted/protected SharedPreferences
            r = self._adb_su(
                f"ls -la /data/data/{pkg}/shared_prefs/ 2>/dev/null")
            log.info("DEEP_EXPLORE: SharedPrefs listing:\n%s", (r.stdout or "")[:1000])

            # Grep ALL SharedPrefs for ANY content (dump the UUID-named ones)
            for uuid_name in ["6087599C-C4B5-4D7C-8264-CD77F8E62571",
                              "B76460B0-936B-4C58-9269-FA54AA6391BA",
                              "DDFC3671-8589-4C96-8F3F-30700D8BC5CE",
                              "FBAA574A-D4BD-4F54-9731-5DA6C7CBF6FD"]:
                r = self._adb_su(
                    f"cat /data/data/{pkg}/shared_prefs/{uuid_name}.xml 2>/dev/null")
                content = (r.stdout or "")[:2000]
                if content:
                    log.info("DEEP_EXPLORE: SharedPref [%s.xml]:\n%s",
                             uuid_name, content)

            # 6. Dump APK manifest for intent filters / deep links
            r = self._adb_su(
                f"dumpsys package {pkg} | grep -A5 'intent-filter\\|scheme\\|host\\|pathPattern\\|Activity' | head -100")
            log.info("DEEP_EXPLORE: Intent filters:\n%s", (r.stdout or "")[:2000])

            # 7. Check for EncryptedSharedPreferences (AndroidX Security)
            r = self._adb_su(
                f"ls -la /data/data/{pkg}/shared_prefs/__androidx_security_crypto_encrypted_prefs__* 2>/dev/null")
            enc_prefs = (r.stdout or "").strip()
            if enc_prefs and "No such file" not in enc_prefs:
                log.info("DEEP_EXPLORE: EncryptedSharedPreferences FOUND: %s", enc_prefs)
            else:
                log.info("DEEP_EXPLORE: No EncryptedSharedPreferences found")

            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/deep_explore",
                json.dumps({"status": "ok", "msg": "See addon logs for results"}),
            )
        except Exception as e:
            log.error("DEEP_EXPLORE: Failed: %s", e)

    def _explore_options_menu(self):
        """Tap the options/three-dot menu on the dashboard and dump its contents.
        The optionsButton at the top-right of the vehicle dashboard may contain
        a vehicle switcher option."""
        try:
            log.info("EXPLORE_MENU: Tapping options menu on dashboard...")

            # Make sure we're on the dashboard first
            fg = self._get_foreground_activity()
            if not fg or VW_PACKAGE not in fg:
                log.info("EXPLORE_MENU: VW app not in foreground — launching...")
                subprocess.run(
                    ["adb", "shell", "am", "start", "-W", "-n",
                     f"{VW_PACKAGE}/com.vw.myVW.activities.MainActivity"],
                    capture_output=True, timeout=30, text=True)
                time.sleep(5)

            # Dump current dashboard state first
            xml_before = self._dump_ui_xml()
            if xml_before:
                opts_btn = self._find_ui_elements(
                    xml_before, resource_id="optionsButton")
                vn = self._find_ui_elements(
                    xml_before, resource_id="vehicleNameTextView")
                if vn:
                    log.info("EXPLORE_MENU: Current vehicle: %s",
                             vn[0][3].get("text", "?"))

                if opts_btn:
                    ox, oy = opts_btn[0][0], opts_btn[0][1]
                    log.info("EXPLORE_MENU: optionsButton found at (%d,%d) "
                             "— tapping", ox, oy)
                else:
                    # Use known position from prior logs
                    ox, oy = 952, 521
                    log.info("EXPLORE_MENU: optionsButton not found in XML "
                             "— using known position (%d,%d)", ox, oy)

                # Tap the options button
                self._adb_tap(ox, oy, label="EXPLORE_MENU-options")
                time.sleep(3)

                # Dump the menu contents
                xml_menu = self._dump_ui_xml()
                if xml_menu:
                    # Log ALL elements in the menu
                    all_elems = self._find_ui_elements(xml_menu, text="")
                    log.info("EXPLORE_MENU: Menu has %d UI elements",
                             len(all_elems) if all_elems else 0)
                    # Log every element with text
                    for elem in (all_elems or []):
                        txt = elem[3].get("text", "")
                        desc = elem[3].get("content-desc", "")
                        rid = elem[3].get("resource-id", "")
                        cls = elem[3].get("class", "")
                        bnds = elem[3].get("bounds", "")
                        if txt or desc:
                            log.info("EXPLORE_MENU:   [%s] text='%s' "
                                     "desc='%s' rid='%s' bounds=%s",
                                     cls.split(".")[-1] if cls else "?",
                                     txt[:80], desc[:80],
                                     rid.split("/")[-1] if "/" in rid else rid,
                                     bnds)

                    # Look specifically for vehicle-related options
                    vehicle_opts = []
                    for kw in ["vehicle", "switch", "garage", "atlas",
                               "buzz", "change", "select", "car"]:
                        hits = self._find_ui_elements(xml_menu, text=kw)
                        if hits:
                            vehicle_opts.extend(hits)
                            log.info("EXPLORE_MENU: Vehicle option '%s' "
                                     "found at (%d,%d)", kw,
                                     hits[0][0], hits[0][1])

                    if not vehicle_opts:
                        log.info("EXPLORE_MENU: No vehicle-related options "
                                 "found in menu")

                # Take a screenshot for visual reference
                self._screencap()

                # Close the menu by pressing BACK
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "input keyevent BACK"],
                    capture_output=True, timeout=10)

            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/explore_menu",
                json.dumps({"status": "ok", "msg": "See addon logs for results"}),
            )
        except Exception as e:
            log.error("EXPLORE_MENU: Failed: %s", e)

    def _switch_vehicle_via_menu(self):
        """Try to switch to Atlas using the dashboard options menu.
        Returns True if successfully switched, False otherwise."""
        try:
            log.info("MENU_SWITCH: Attempting vehicle switch via options menu...")

            xml = self._dump_ui_xml()
            if not xml:
                return False

            # Find the optionsButton
            opts_btn = self._find_ui_elements(
                xml, resource_id="optionsButton")
            if opts_btn:
                ox, oy = opts_btn[0][0], opts_btn[0][1]
            else:
                ox, oy = 952, 521
                log.info("MENU_SWITCH: Using known optionsButton position")

            self._adb_tap(ox, oy, label="MENU_SWITCH-options")
            time.sleep(3)

            menu_xml = self._dump_ui_xml()
            if not menu_xml:
                log.warning("MENU_SWITCH: No XML after tapping options")
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "input keyevent BACK"],
                    capture_output=True, timeout=10)
                return False

            # Look for vehicle-related menu items
            # v1.52.2: Skip known bad matches like "View vehicle
            # information" which goes to an info page, not a picker
            skip_texts = {"view vehicle information",
                          "vehicle information"}
            for kw in ["switch vehicle", "change vehicle",
                        "select vehicle", "garage", "atlas",
                        "vehicle", "switch", "car"]:
                hits = self._find_ui_elements(menu_xml, text=kw)
                if hits:
                    hx, hy = hits[0][0], hits[0][1]
                    hit_text = hits[0][3].get("text", "")
                    # Skip known bad matches
                    if hit_text.strip().lower() in skip_texts:
                        log.info("MENU_SWITCH: Skipping '%s' "
                                 "(not a vehicle picker)", hit_text)
                        continue
                    log.info("MENU_SWITCH: Found '%s' at (%d,%d) — tapping",
                             hit_text, hx, hy)
                    self._adb_tap(hx, hy, label=f"MENU_SWITCH-{kw}")
                    time.sleep(5)

                    # Check if we got to a vehicle picker or the Atlas dashboard
                    pick_xml = self._dump_ui_xml()
                    if pick_xml:
                        # Look for Atlas in whatever appeared
                        atlas_pick = self._find_ui_elements(pick_xml, text="Atlas")
                        if atlas_pick:
                            log.info("MENU_SWITCH: Atlas found in picker at "
                                     "(%d,%d) — tapping",
                                     atlas_pick[0][0], atlas_pick[0][1])
                            self._adb_tap(
                                atlas_pick[0][0], atlas_pick[0][1],
                                label="MENU_SWITCH-atlas")
                            time.sleep(8)

                            # Verify
                            ver_xml = self._dump_ui_xml()
                            if ver_xml:
                                vn = self._find_ui_elements(
                                    ver_xml,
                                    resource_id="vehicleNameTextView")
                                if vn and "atlas" in vn[0][3].get(
                                        "text", "").lower():
                                    log.info("MENU_SWITCH: SUCCESS — Atlas "
                                             "dashboard loaded!")
                                    return True

                        # Check if we went straight to Atlas dashboard
                        vn = self._find_ui_elements(
                            pick_xml,
                            resource_id="vehicleNameTextView")
                        if vn and "atlas" in vn[0][3].get(
                                "text", "").lower():
                            log.info("MENU_SWITCH: Direct switch to Atlas!")
                            return True

            # Close menu if still open
            log.info("MENU_SWITCH: No vehicle option found in menu")
            subprocess.run(
                ["adb", "shell", "su", "-c",
                 "input keyevent BACK"],
                capture_output=True, timeout=10)
            return False

        except Exception as e:
            log.error("MENU_SWITCH: Failed: %s", e)
            return False

    def _verify_atlas_dashboard(self, xml):
        """Verify we're on the Atlas (ICE) dashboard, not ID. Buzz (EV).
        Checks for ICE-specific elements and absence of EV elements.
        Returns (is_atlas, confidence) tuple."""
        if not xml:
            return False, "no_xml"

        is_atlas_header = False
        is_ice_content = False
        is_ev_content = False

        # Check vehicle name
        vn = self._find_ui_elements(xml, resource_id="vehicleNameTextView")
        if vn:
            name = vn[0][3].get("text", "")
            if "atlas" in name.lower():
                is_atlas_header = True
            elif "buzz" in name.lower() or "id." in name.lower():
                return False, f"header_says_{name}"

        # Check for ICE-specific elements
        ice_indicators = [
            ("Remote start", "text"),
            ("remoteStartButton", "rid"),
            # ICE vehicles show fuel level, not battery
        ]
        for indicator, itype in ice_indicators:
            if itype == "text":
                hits = self._find_ui_elements(xml, text=indicator)
            else:
                hits = self._find_ui_elements(xml, resource_id=indicator)
            if hits:
                is_ice_content = True
                log.info("VERIFY_ATLAS: ICE indicator found: %s", indicator)

        # Check for EV-specific elements (should NOT be present on Atlas)
        # NOTE: "Est. km" / "Est. mi" appear on ICE vehicles too (fuel
        # range), so they are NOT reliable EV indicators. Only truly
        # EV-specific strings are listed here.
        ev_indicators = ["Plugged in", "Start charging", "Battery"]
        for ev_ind in ev_indicators:
            hits = self._find_ui_elements(xml, text=ev_ind)
            if hits:
                is_ev_content = True
                log.info("VERIFY_ATLAS: EV indicator found (WRONG): %s",
                         ev_ind)

        # If we found definitive ICE indicators (remoteStartButton exists
        # only on ICE vehicles), trust those even if a borderline EV
        # indicator slipped through.
        if is_ice_content and is_atlas_header:
            return True, "header_and_ice_content"
        if is_ice_content:
            return True, "ice_content_only"
        if is_ev_content:
            return False, "ev_content_present"
        if is_atlas_header:
            return True, "header_only"

        return False, "inconclusive"

    def _switch_vehicle(self, target_vid=None):
        """Switch the VW app to a different vehicle using uiautomator.
        Finds vehicle picker in the UI, taps to switch, waits for token."""
        if not target_vid:
            log.error("SWITCH: No target vehicle ID provided")
            return

        # Map vehicle IDs to expected display names for UI matching
        vid_names = {
            "702b3cc5": "Buzz",
            "90bf07c5": "Atlas",
        }
        target_short = target_vid[:8]
        target_name = vid_names.get(target_short, target_short)
        log.info("SWITCH: Switching to %s (%s)...", target_name, target_vid[:16])

        try:
            # Force-launch the Garage activity which shows both vehicles
            log.info("SWITCH: Launching Garage activity...")
            subprocess.run(
                ["adb", "shell", "am", "start", "-n",
                 f"{VW_PACKAGE}/com.vw.myVW.activities.ForcedGarageActivity"],
                capture_output=True, timeout=10)
            time.sleep(5)

            # Step 1: Dump UI, dismiss blocking dialogs, then look for vehicle picker
            xml = self._dump_ui_xml()
            if not xml:
                log.error("SWITCH: uiautomator dump failed")
                return

            # Dismiss blocking dialogs (PIN, location, permissions, etc.)
            dialogs_dismissed = 0
            for dismiss_attempt in range(8):
                if not xml:
                    break
                dismissed_this_round = False

                # 1. PIN/SPIN dialog
                if self._find_ui_elements(xml, resource_id="pin_entry") or \
                   self._find_ui_elements(xml, resource_id="button_cancel"):
                    log.info("SWITCH: Dismissing PIN/SPIN dialog (attempt %d)...",
                             dismiss_attempt + 1)
                    if not self._tap_element(xml, "cancel PIN", resource_id="button_cancel"):
                        subprocess.run(["adb", "shell", "su", "-c", "input keyevent BACK"],
                                       capture_output=True, timeout=10)
                    time.sleep(2)
                    dismissed_this_round = True

                # 2. App "Continue" buttons (location permission, onboarding, etc.)
                elif self._find_ui_elements(xml, resource_id="continueButton"):
                    log.info("SWITCH: Tapping app Continue button...")
                    self._tap_element(xml, "continueButton", resource_id="continueButton")
                    time.sleep(3)
                    dismissed_this_round = True

                # 3. Android system permission dialogs
                elif self._find_ui_elements(xml, resource_id="com.android.permissioncontroller"):
                    # Try "While using the app" first, then "Allow", then "Only this time"
                    for perm_text in ["While using the app", "While using", "Allow", "Only this time"]:
                        if self._find_ui_elements(xml, text=perm_text):
                            log.info("SWITCH: Granting permission: %s", perm_text)
                            self._tap_element(xml, f"perm:{perm_text}", text=perm_text)
                            time.sleep(2)
                            dismissed_this_round = True
                            break
                    if not dismissed_this_round:
                        # Fallback: tap any button in the permission dialog
                        for btn_id in ["permission_allow_button",
                                       "permission_allow_foreground_only_button",
                                       "permission_allow_one_time_button"]:
                            if self._find_ui_elements(xml, resource_id=btn_id):
                                self._tap_element(xml, f"perm:{btn_id}", resource_id=btn_id)
                                time.sleep(2)
                                dismissed_this_round = True
                                break

                # 4. Alert dialog dismiss buttons
                elif self._find_ui_elements(xml, resource_id="android:id/button2"):
                    self._tap_element(xml, "dismiss alert", resource_id="android:id/button2")
                    time.sleep(2)
                    dismissed_this_round = True

                # 5. VW app interstitials (maintenance notices, announcements)
                elif self._dismiss_vw_interstitials(xml=xml, max_attempts=1):
                    dismissed_this_round = True

                # 6. Generic dismiss buttons (OK, Close, Continue, Skip, etc.)
                else:
                    for dismiss_text in ["Close app", "OK", "Close", "Dismiss",
                                         "Not Now", "Continue",
                                         "Skip", "Got it", "CONTINUE", "SKIP"]:
                        if self._find_ui_elements(xml, text=dismiss_text):
                            self._tap_element(xml, f"dismiss:{dismiss_text}", text=dismiss_text)
                            time.sleep(2)
                            dismissed_this_round = True
                            break

                if dismissed_this_round:
                    dialogs_dismissed += 1
                    xml = self._dump_ui_xml()
                    continue
                break  # No more dialogs to dismiss

            # If PIN dialog is STILL blocking, force-stop + relaunch
            if xml and (self._find_ui_elements(xml, resource_id="pin_entry") or
                        self._find_ui_elements(xml, resource_id="button_cancel")):
                log.warning("SWITCH: PIN dialog persists — force-stopping app...")
                subprocess.run(["adb", "shell", "am", "force-stop", VW_PACKAGE],
                               capture_output=True, timeout=10)
                time.sleep(3)
                subprocess.run(
                    ["adb", "shell", "am", "start",
                     "-a", "android.intent.action.MAIN",
                     "-c", "android.intent.category.LAUNCHER",
                     VW_PACKAGE],
                    capture_output=True, timeout=10)
                time.sleep(8)
                xml = self._dump_ui_xml()
                if not xml:
                    log.error("SWITCH: UI dump failed after relaunch")
                    return

            if dialogs_dismissed:
                log.info("SWITCH: Dismissed %d dialog(s)", dialogs_dismissed)

            # Log all elements for debugging
            import xml.etree.ElementTree as ET
            import re
            try:
                root = ET.fromstring(xml)
                for node in root.iter("node"):
                    a = node.attrib
                    txt = a.get("text", "")
                    desc = a.get("content-desc", "")
                    rid = a.get("resource-id", "")
                    cls = a.get("class", "").split(".")[-1]
                    clickable = a.get("clickable", "false")
                    bounds = a.get("bounds", "")
                    if txt or desc or clickable == "true":
                        log.info("SWITCH_UI: %s bounds=%s click=%s text='%s' desc='%s' id='%s'",
                                 cls, bounds, clickable, txt[:50], desc[:50], rid[:60])
            except Exception as e:
                log.warning("SWITCH: XML parse error: %s", e)

            # Step 2: Look for vehicle cards in the Garage
            # ForcedGarageActivity shows vehiclesRecyclerView with cards
            # containing vehicleNameTextView (e.g., "2024 Atlas", "2025 ID. Buzz 1st Edition")
            # Newer Compose-based VW app has no resource IDs — also check
            # by VIN pattern via _find_compose_vehicle_cards.
            picker_searches = [
                # Search for vehicle names (Garage screen)
                {"text": "Atlas"},
                {"text": "2024 Atlas"},
                {"text": "Buzz"},
                {"text": "ID. Buzz"},
                {"text": "2025 ID. Buzz"},
                # Search by resource IDs (legacy)
                {"resource_id": "vehicleNameTextView"},
                {"resource_id": "vehiclesRecyclerView"},
                {"resource_id": "vehicle"},
                {"resource_id": "vehiclePicker"},
                {"resource_id": "garage"},
                {"content_desc": "vehicle"},
            ]

            found_current = None
            found_target = None
            for search in picker_searches:
                elems = self._find_ui_elements(xml, **search)
                for cx, cy, bounds, attrs in elems:
                    txt = attrs.get("text", "").lower()
                    desc = attrs.get("content-desc", "").lower()
                    combined = txt + " " + desc
                    if target_name.lower() in combined:
                        found_target = (cx, cy, bounds, attrs)
                        log.info("SWITCH: Found TARGET '%s' at (%d,%d) %s",
                                 target_name, cx, cy, bounds)
                    elif any(v in combined for v in ["buzz", "atlas"]):
                        found_current = (cx, cy, bounds, attrs)
                        log.info("SWITCH: Found CURRENT vehicle at (%d,%d) %s text='%s'",
                                 cx, cy, bounds, attrs.get("text", "")[:40])

            # Compose fallback: use VIN-based card detection
            if not found_target and not found_current:
                compose_cards, compose_vins = self._find_compose_vehicle_cards(xml)
                # Map target vehicle to its VIN prefix for matching
                vin_prefixes = {"Atlas": self._ATLAS_VIN_PREFIX,
                                "Buzz": "WVG"}
                target_vin_pfx = vin_prefixes.get(target_name, "")
                for i, (cx, cy, bounds, attrs) in enumerate(compose_cards):
                    txt = attrs.get("text", "").lower()
                    vin = compose_vins[i][3].get("text", "") if i < len(compose_vins) else ""
                    # Match by name OR by VIN prefix
                    if (target_name.lower() in txt or
                            (target_vin_pfx and vin.startswith(target_vin_pfx))):
                        found_target = (cx, cy, bounds, attrs)
                        log.info("SWITCH: Compose found TARGET '%s' "
                                 "(VIN=%s) at (%d,%d)",
                                 target_name, vin[:8], cx, cy)
                    elif any(v in txt for v in ["buzz", "atlas"]):
                        found_current = (cx, cy, bounds, attrs)
                        log.info("SWITCH: Compose found CURRENT at "
                                 "(%d,%d) text='%s'",
                                 cx, cy, attrs.get("text", "")[:40])

            # If target vehicle is directly visible, tap it
            if found_target:
                cx, cy, bounds, attrs = found_target
                log.info("SWITCH: Tapping target vehicle '%s' at (%d,%d)", target_name, cx, cy)
                subprocess.run(["adb", "shell", "su", "-c",
                                f"input tap {cx} {cy}"],
                               capture_output=True, timeout=10)
                time.sleep(5)
            elif found_current:
                # Tap the current vehicle to open picker, then look for target
                cx, cy, bounds, attrs = found_current
                log.info("SWITCH: Tapping current vehicle to open picker at (%d,%d)", cx, cy)
                subprocess.run(["adb", "shell", "su", "-c",
                                f"input tap {cx} {cy}"],
                               capture_output=True, timeout=10)
                time.sleep(3)

                # Re-dump UI to find target in dropdown
                xml2 = self._dump_ui_xml()
                if xml2:
                    target_elems = self._find_ui_elements(xml2, text=target_name)
                    if target_elems:
                        cx2, cy2, bounds2, attrs2 = target_elems[0]
                        log.info("SWITCH: Tapping '%s' in dropdown at (%d,%d)",
                                 target_name, cx2, cy2)
                        subprocess.run(["adb", "shell", "su", "-c",
                                        f"input tap {cx2} {cy2}"],
                                       capture_output=True, timeout=10)
                        time.sleep(5)
                    else:
                        log.warning("SWITCH: Target '%s' not found in dropdown", target_name)
                        # Log dropdown elements
                        try:
                            root2 = ET.fromstring(xml2)
                            for node in root2.iter("node"):
                                a = node.attrib
                                if a.get("text") or a.get("content-desc"):
                                    log.info("SWITCH_DROPDOWN: text='%s' desc='%s' bounds=%s",
                                             a.get("text", "")[:40], a.get("content-desc", "")[:40],
                                             a.get("bounds", ""))
                        except Exception:
                            pass
            else:
                log.warning("SWITCH: No vehicle picker found in UI — trying tap at top of screen")
                # Fallback: tap the top area where vehicle picker usually is
                subprocess.run(["adb", "shell", "su", "-c",
                                "input tap 360 150"],
                               capture_output=True, timeout=10)
                time.sleep(3)
                xml2 = self._dump_ui_xml()
                if xml2:
                    target_elems = self._find_ui_elements(xml2, text=target_name)
                    if target_elems:
                        cx2, cy2 = target_elems[0][0], target_elems[0][1]
                        log.info("SWITCH: Found '%s' after top tap at (%d,%d)", target_name, cx2, cy2)
                        subprocess.run(["adb", "shell", "su", "-c",
                                        f"input tap {cx2} {cy2}"],
                                       capture_output=True, timeout=10)
                        time.sleep(5)

            # Step 2.5: Handle SPIN dialog if it appeared after vehicle tap
            time.sleep(2)
            xml_spin = self._dump_ui_xml()
            if xml_spin:
                spin_entered = self._enter_spin_if_present(xml_spin)
                if spin_entered:
                    log.info("SWITCH: SPIN entered — waiting for session to establish...")
                    time.sleep(8)  # Give the app time to process the SPIN

            # Step 3: Wait for vehicle-scoped token
            log.info("SWITCH: Waiting for %s-scoped token...", target_name)
            for i in range(12):  # 60s max
                time.sleep(5)
                token = self._get_valid_token(target_vid, vehicle_only=True)
                if token:
                    log.info("SWITCH: SUCCESS — got %s token after %ds!", target_name, (i + 1) * 5)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/switch_vehicle",
                        json.dumps({"status": "success", "vehicle": target_vid}),
                    )
                    return
            log.warning("SWITCH: No %s token after 60s", target_name)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/switch_vehicle",
                json.dumps({"status": "no_token", "vehicle": target_vid}),
            )

        except Exception as e:
            log.error("SWITCH: Failed: %s", e)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/switch_vehicle",
                json.dumps({"status": "error", "msg": str(e)}),
            )

    def _enter_spin_if_present(self, xml_str):
        """Detect and enter S-PIN in a dialog. Returns True if SPIN was entered."""
        if xml_str and self._find_ui_elements(xml_str, text=VW_APP_PIN_PROMPT):
            return self._enter_app_pin(xml_str)
        if not xml_str or not self.vw_spin:
            return False

        # Look for PIN entry indicators (strong match — specific resource IDs)
        has_pin_entry = bool(self._find_ui_elements(xml_str, resource_id="pin_entry"))
        has_pin_field = bool(self._find_ui_elements(xml_str, resource_id="pin"))

        if has_pin_entry or has_pin_field:
            log.info("SPIN_ENTRY: SPIN dialog detected (pin_entry=%s pin=%s)",
                     has_pin_entry, has_pin_field)
        else:
            # Fallback: generic EditText + confirm button
            has_edittext = bool(self._find_ui_elements(xml_str, class_name="EditText"))
            has_confirm = (
                bool(self._find_ui_elements(xml_str, resource_id="button_ok")) or
                bool(self._find_ui_elements(xml_str, text="Confirm")) or
                bool(self._find_ui_elements(xml_str, text="Verify")) or
                bool(self._find_ui_elements(xml_str, text="OK"))
            )

            if not (has_edittext and has_confirm):
                return False

            # Exclude login/OIDC pages — they have EditText + buttons but
            # are NOT PIN dialogs. Without this check the relay enters the
            # S-PIN into the email/password field on the VW login page.
            is_login_page = (
                bool(self._find_ui_elements(xml_str, text="Email")) or
                bool(self._find_ui_elements(xml_str, text="Welcome")) or
                bool(self._find_ui_elements(xml_str, text="Create account")) or
                bool(self._find_ui_elements(xml_str, text="Next")) or
                bool(self._find_ui_elements(xml_str, text="Password")) or
                bool(self._find_ui_elements(xml_str, text="Sign in")) or
                bool(self._find_ui_elements(xml_str, text="Log in")) or
                bool(self._find_ui_elements(xml_str, text="Forgot password")) or
                bool(self._find_ui_elements(xml_str, text="Volkswagen ID"))
            )
            if is_login_page:
                log.info("SPIN_ENTRY: Skipping — login/auth page detected "
                         "(edittext+confirm present but login indicators found)")
                return False

            log.info("SPIN_ENTRY: SPIN dialog detected via fallback "
                     "(edittext=%s confirm=%s)", has_edittext, has_confirm)

        # Strategy 1: Tap pin_entry or EditText field, then type SPIN digits
        target_field = None
        if has_pin_entry:
            elems = self._find_ui_elements(xml_str, resource_id="pin_entry")
            if elems:
                target_field = elems[0]
        elif has_pin_field:
            elems = self._find_ui_elements(xml_str, resource_id="pin")
            if elems:
                target_field = elems[0]
        elif has_edittext:
            elems = self._find_ui_elements(xml_str, class_name="EditText")
            if elems:
                target_field = elems[0]

        if target_field:
            cx, cy = target_field[0], target_field[1]
            log.info("SPIN_ENTRY: Tapping PIN field at (%d, %d)", cx, cy)
            subprocess.run(["adb", "shell", "su", "-c",
                            f"input tap {cx} {cy}"],
                          capture_output=True, timeout=10)
            time.sleep(1)

        # Type the SPIN digits
        log.info("SPIN_ENTRY: Typing S-PIN (%d digits)...", len(self.vw_spin))
        subprocess.run(["adb", "shell", "su", "-c",
                        f"input text {self.vw_spin}"],
                      capture_output=True, timeout=10)
        time.sleep(1)

        # Re-dump UI and tap Confirm/Verify/OK
        xml2 = self._dump_ui_xml()
        if xml2:
            for btn_search in [
                {"resource_id": "button_ok"},
                {"text": "Confirm"},
                {"text": "Verify"},
                {"text": "OK"},
                {"text": "Submit"},
                {"text": "CONFIRM"},
                {"text": "VERIFY"},
            ]:
                elems = self._find_ui_elements(xml2, **btn_search)
                if elems:
                    cx, cy = elems[0][0], elems[0][1]
                    log.info("SPIN_ENTRY: Tapping confirm button at (%d, %d) [%s]",
                             cx, cy, btn_search)
                    subprocess.run(["adb", "shell", "su", "-c",
                                    f"input tap {cx} {cy}"],
                                  capture_output=True, timeout=10)
                    log.info("SPIN_ENTRY: S-PIN submitted successfully")
                    return True

        # Fallback: press Enter key
        log.info("SPIN_ENTRY: No confirm button found — pressing Enter")
        subprocess.run(["adb", "shell", "su", "-c", "input keyevent ENTER"],
                      capture_output=True, timeout=10)
        return True

    def _enter_app_pin(self, xml_str):
        """Enter the S-PIN on the app's "Enter PIN" sheet.

        The sheet has no resource IDs and unlabelled buttons.  If it is still
        there after one attempt, stop trying until the add-on restarts, so a
        wrong S-PIN is never repeated.  Returns True if the sheet closed.
        """
        if not self.vw_spin:
            if not getattr(self, "_pin_warned", False):
                self._pin_warned = True
                log.warning("SPIN_ENTRY: The app is asking for your PIN and "
                            "vw_spin is not set — set it in the add-on "
                            "options or enter it on the phone")
            return False
        if getattr(self, "_pin_failed", False):
            return False
        fields = self._find_ui_elements(xml_str, class_name="EditText")
        if not fields:
            return False

        def _input(*args):
            subprocess.run(["adb", "shell", "su", "-c", " ".join(args)],
                           capture_output=True, timeout=10)

        def _after():
            time.sleep(3)
            xml = self._dump_ui_xml()
            closed = bool(xml) and not self._find_ui_elements(
                xml, text=VW_APP_PIN_PROMPT)
            return xml, closed

        log.info("SPIN_ENTRY: App is asking for the PIN — entering S-PIN")
        _input("input tap", str(fields[0][0]), str(fields[0][1]))
        time.sleep(1)
        _input("input text", self.vw_spin)
        xml, closed = _after()
        if not closed:
            # The submit button is the unlabelled one below the field
            field_bottom = int(fields[0][2].rsplit(",", 1)[1].rstrip("]"))
            below = [b for b in self._find_ui_elements(xml, class_name="Button")
                     if b[1] > field_bottom
                     and b[3].get("clickable") == "true"
                     and b[3].get("enabled") == "true"]
            if below:
                _input("input tap", str(below[0][0]), str(below[0][1]))
            else:
                _input("input keyevent ENTER")
            xml, closed = _after()

        if closed:
            log.info("SPIN_ENTRY: PIN accepted")
            return True
        self._pin_failed = True
        log.error("SPIN_ENTRY: The PIN screen is still up after one attempt. "
                  "Not trying again until the add-on restarts — check vw_spin "
                  "or enter the PIN on the phone")
        return False

    def _clear_app_data(self):
        """Clear VW app data (manual MQTT command only).
        WARNING: This destroys vehicle pairings and cached sessions.
        Should only be used as a last resort via manual MQTT command.
        Automatic recovery paths should NEVER call this."""
        try:
            log.warning("CLEAR: ⚠ Clearing VW app data — this WILL "
                        "destroy vehicle pairings! (manual command)")
            subprocess.run(
                ["adb", "shell", "pm", "clear", VW_PACKAGE],
                capture_output=True, timeout=15,
            )
            log.info("CLEAR: App data cleared. Use auto_login to re-authenticate.")
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/clear_data",
                json.dumps({"status": "ok", "msg": "App data cleared"}),
            )
        except Exception as e:
            log.error("CLEAR: Failed: %s", e)

    def _dump_ui_xml(self):
        """Dump UI hierarchy via uiautomator and return parsed XML string."""
        import xml.etree.ElementTree as ET
        try:
            subprocess.run(
                ["adb", "shell", "uiautomator", "dump", "/data/local/tmp/ui.xml"],
                capture_output=True, text=True, timeout=15,
            )
            r = subprocess.run(
                ["adb", "shell", "cat", "/data/local/tmp/ui.xml"],
                capture_output=True, text=True, timeout=15,
            )
            return r.stdout.strip() if r.returncode == 0 else None
        except Exception as e:
            log.warning("UI_XML: dump failed: %s", e)
            return None

    def _log_ui_summary(self, xml_str, tag, limit=8):
        """Log a compact one-line summary of VW package UI elements."""
        try:
            import xml.etree.ElementTree as _ET
            root = _ET.fromstring(xml_str)
        except Exception:
            return
        labels = []
        for node in root.iter("node"):
            if node.get("package") != VW_PACKAGE:
                continue
            label = node.get("text") or node.get("content-desc") or ""
            if label and label not in labels:
                labels.append(label)
        if not labels:
            return
        shown = labels[:limit]
        extra = len(labels) - len(shown)
        summary = " | ".join(shown)
        if extra:
            summary += f" | (+{extra} more)"
        log.info("UI_SUMMARY[%s]: %s", tag, summary)

    def _find_ui_elements(self, xml_str, text=None, content_desc=None,
                          resource_id=None, class_name=None):
        """Find UI elements by attributes. Returns list of (cx, cy, bounds, attrs)."""
        import xml.etree.ElementTree as ET
        import re
        results = []
        if not xml_str:
            return results
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError as e:
            log.warning("UI_XML: parse error: %s", e)
            return results

        for node in root.iter("node"):
            attrs = node.attrib
            match = True
            exact = True  # Track if this is an exact match vs substring
            if text:
                node_text = attrs.get("text", "")
                if text.lower() == node_text.lower():
                    pass  # exact match
                elif text.lower() in node_text.lower():
                    exact = False  # substring match
                else:
                    match = False
            if content_desc:
                node_desc = attrs.get("content-desc", "")
                if content_desc.lower() == node_desc.lower():
                    pass
                elif content_desc.lower() in node_desc.lower():
                    exact = False
                else:
                    match = False
            if resource_id and resource_id.lower() not in attrs.get("resource-id", "").lower():
                match = False
            if class_name and class_name not in attrs.get("class", ""):
                match = False
            if match and (text or content_desc or resource_id or class_name):
                bounds_str = attrs.get("bounds", "")
                m = re.match(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', bounds_str)
                if m:
                    x1, y1, x2, y2 = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
                    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
                    results.append((cx, cy, bounds_str, attrs, exact))
        # Sort: exact matches first, then substring matches
        results.sort(key=lambda r: (0 if r[4] else 1))
        # Strip the exact flag from results for backward compat
        return [(cx, cy, bounds, attrs) for cx, cy, bounds, attrs, _ in results]

    def _find_compose_vehicle_cards(self, xml_str):
        """Find vehicle cards in Compose-based Garage UI (no resource IDs).

        Newer VW app versions use Jetpack Compose which renders TextViews
        with empty resource-id. This method finds vehicle cards by:
        1. Locating TextViews whose text matches VIN pattern (17 chars)
        2. Finding the clickable parent View that contains each VIN
        3. Finding the vehicle name TextView inside each parent

        Returns (cards, vins) where each is a list of (cx, cy, bounds, attrs)
        tuples compatible with _find_ui_elements output.
        """
        import xml.etree.ElementTree as ET
        import re

        cards = []
        vins_found = []

        if not xml_str:
            return cards, vins_found

        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            return cards, vins_found

        vin_pattern = re.compile(r'^[A-HJ-NPR-Z0-9]{17}$')
        bounds_re = re.compile(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]')

        text_nodes = []     # (text, x1, y1, x2, y2, attrs)
        clickable_views = []  # (x1, y1, x2, y2, attrs)

        for node in root.iter("node"):
            attrs = node.attrib
            text_val = attrs.get("text", "")
            cls = attrs.get("class", "")
            clickable = attrs.get("clickable", "false")
            bounds_str = attrs.get("bounds", "")

            m = bounds_re.match(bounds_str)
            if not m:
                continue
            x1, y1, x2, y2 = (int(m.group(1)), int(m.group(2)),
                               int(m.group(3)), int(m.group(4)))

            if text_val and "TextView" in cls:
                text_nodes.append((text_val, x1, y1, x2, y2, attrs))

            if clickable == "true" and "View" in cls:
                clickable_views.append((x1, y1, x2, y2, attrs))

        # Find VIN text nodes
        vin_nodes = [(t, x1, y1, x2, y2, a)
                     for t, x1, y1, x2, y2, a in text_nodes
                     if vin_pattern.match(t)]

        if not vin_nodes:
            log.debug("COMPOSE: No VIN-pattern TextViews found")
            return cards, vins_found

        log.info("COMPOSE: Found %d VIN(s): %s",
                 len(vin_nodes),
                 ", ".join(v[0] for v in vin_nodes))

        for vin_text, vx1, vy1, vx2, vy2, vin_attrs in vin_nodes:
            # Find smallest clickable view containing this VIN
            parent = None
            parent_area = float('inf')
            for cx1, cy1, cx2, cy2, c_attrs in clickable_views:
                if cx1 <= vx1 and cy1 <= vy1 and cx2 >= vx2 and cy2 >= vy2:
                    area = (cx2 - cx1) * (cy2 - cy1)
                    if area < parent_area:
                        parent = (cx1, cy1, cx2, cy2, c_attrs)
                        parent_area = area

            if parent:
                px1, py1, px2, py2, p_attrs = parent
                # Find vehicle name: non-VIN text inside the same parent
                name_text = "?"
                for t, tx1, ty1, tx2, ty2, _ in text_nodes:
                    if (not vin_pattern.match(t)
                            and t.lower() not in ("log out", "")
                            and px1 <= tx1 and py1 <= ty1
                            and px2 >= tx2 and py2 >= ty2):
                        name_text = t
                        break

                pcx = (px1 + px2) // 2
                pcy = (py1 + py2) // 2
                card_attrs = dict(p_attrs)
                card_attrs["text"] = name_text
                cards.append((pcx, pcy,
                              p_attrs.get("bounds", ""), card_attrs))

                vcx = (vx1 + vx2) // 2
                vcy = (vy1 + vy2) // 2
                vin_a = dict(vin_attrs)
                vins_found.append((vcx, vcy,
                                   vin_attrs.get("bounds", ""), vin_a))

                log.info("COMPOSE: Card '%s' VIN=%s at (%d,%d)",
                         name_text, vin_text, pcx, pcy)
            else:
                log.warning("COMPOSE: No clickable parent for VIN %s",
                            vin_text)

        return cards, vins_found

    # Atlas VIN prefix — the first 3 characters of an Atlas's VIN
    _ATLAS_VIN_PREFIX = "1V2"

    def _tap_atlas_in_garage(self, xml, label_suffix=""):
        """Find and tap the Atlas card in the Garage screen.

        v1.53.14: Tries three methods in order:
          1. Text search for "Atlas" (classic View-based UI)
          2. Compose vehicle cards via VIN matching (Jetpack Compose UI)
          3. Blind tap at known position (540, 1229) as last resort

        Returns True if a tap was issued, False if no XML provided.
        """
        if not xml:
            return False

        label = f"garage-Atlas-{label_suffix}" if label_suffix else "garage-Atlas"

        # Method 1: Text-based search for "Atlas"
        at_r = self._find_ui_elements(xml, text="Atlas")
        if at_r:
            self._adb_tap(at_r[0][0], at_r[0][1],
                          label=f"{label}-text")
            log.info("GARAGE_TAP: Found 'Atlas' text at (%d,%d)",
                     at_r[0][0], at_r[0][1])
            return True

        # Method 2: Compose vehicle cards (VIN-based detection)
        cards, vins = self._find_compose_vehicle_cards(xml)
        if cards:
            for i, (vcx, vcy, vbounds, vattrs) in enumerate(vins):
                vin = vattrs.get("text", "")
                if vin.startswith(self._ATLAS_VIN_PREFIX):
                    ccx, ccy = cards[i][0], cards[i][1]
                    self._adb_tap(ccx, ccy,
                                  label=f"{label}-compose")
                    log.info("GARAGE_TAP: Found Atlas via VIN %s "
                             "at (%d,%d)", vin[:8], ccx, ccy)
                    return True
            # Cards found but none matched Atlas VIN — log what we see
            log.warning("GARAGE_TAP: Compose cards found but no Atlas "
                        "VIN (prefix %s). Cards: %s",
                        self._ATLAS_VIN_PREFIX,
                        [(v[3].get("text", "?")[:8],
                          c[3].get("text", "?"))
                         for c, v in zip(cards, vins)])

        # Method 3: Blind tap at known garage position
        log.info("GARAGE_TAP: No Atlas text or VIN found — blind tap "
                 "at (540, 1229)")
        self._adb_tap(540, 1229, label=f"{label}-blind")
        return True

    def _log_dashboard_buttons(self, xml_str):
        """Log all clickable/visible elements on the dashboard for debugging."""
        import xml.etree.ElementTree as ET
        import re
        if not xml_str:
            return
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            return
        log.info("UI_RST: === Dashboard elements ===")
        for node in root.iter("node"):
            attrs = node.attrib
            text = attrs.get("text", "")
            desc = attrs.get("content-desc", "")
            rid = attrs.get("resource-id", "")
            clickable = attrs.get("clickable", "false")
            bounds = attrs.get("bounds", "")
            # Log elements that have text, content-desc, or are clickable
            if text or desc or clickable == "true":
                log.info("  [%s] text='%s' desc='%s' rid='%s' click=%s bounds=%s",
                         attrs.get("class", "?"), text[:60], desc[:60],
                         rid.split("/")[-1] if "/" in rid else rid,
                         clickable, bounds)
        log.info("UI_RST: === End dashboard elements ===")

    def _tap_element(self, xml_str, desc, text=None, content_desc=None,
                     resource_id=None, class_name=None, index=0):
        """Find element in UI XML and tap its center. Returns True if tapped.

        v1.58.1: zero-area matches (covered by the soft keyboard or outside
        the viewport) are skipped — tapping them always misses.
        """
        elems = self._find_ui_elements(xml_str, text=text, content_desc=content_desc,
                                       resource_id=resource_id, class_name=class_name)
        visible = [e for e in elems if bounds_tappable(e[2])]
        if len(visible) < len(elems):
            log.info("AUTO_LOGIN: %s — ignoring %d zero-area match(es) %s "
                     "(behind keyboard or off-screen)", desc,
                     len(elems) - len(visible),
                     [e[2] for e in elems if not bounds_tappable(e[2])][:3])
        if visible and index < len(visible):
            cx, cy, bounds, attrs = visible[index]
            log.info("AUTO_LOGIN: tap_element(%d,%d) %s [%s] text='%s'",
                     cx, cy, desc, bounds, attrs.get("text", "")[:50])
            subprocess.run(["adb", "shell", "su", "-c",
                            f"input tap {cx} {cy}"],
                           capture_output=True, timeout=10)
            return True
        else:
            search = text or content_desc or resource_id or class_name
            log.warning("AUTO_LOGIN: element NOT FOUND: %s (search=%s, found=%d, "
                        "tappable=%d)", desc, search, len(elems), len(visible))
            return False

    def _keyboard_shown(self):
        """True/False if the soft keyboard is showing, None if unknown."""
        try:
            r = subprocess.run(["adb", "shell", "dumpsys", "input_method"],
                               capture_output=True, text=True, timeout=15)
            return ime_shown(r.stdout)
        except Exception as e:
            log.debug("AUTO_LOGIN: dumpsys input_method failed: %s", e)
            return None

    def _hide_keyboard(self):
        """Close the soft keyboard so the WebView lays out its buttons above
        it.  BACK is sent only when the keyboard is confirmed visible — with
        no keyboard up, BACK would navigate out of the login WebView."""
        shown = self._keyboard_shown()
        log.info("AUTO_LOGIN: soft keyboard shown=%s", shown)
        if shown:
            subprocess.run(["adb", "shell", "input", "keyevent", "KEYCODE_BACK"],
                           capture_output=True, timeout=10)
            time.sleep(1.5)
            return True
        return False

    def _auto_login(self):
        """Automated login flow: restart app → fill WebView credentials.
        Uses uiautomator dump to find UI elements dynamically.
        Does NOT clear app data — that destroys vehicle pairings and
        cached sessions.  The root cause of login issues is always
        Play Integrity failures, not OAuth corruption.

        App flow (without data wipe):
          1. Force-stop app → relaunch
          2. If on splash/welcome → dismiss
          3. If on native login screen → tap "Log in" (id=loginButton)
          4. AzsCallbackActivity WebView → OIDC email page (id=input_email, btn=next-btn)
          5. OIDC password page (id=password)
          6. Redirect back to app → Frida captures token
          7. Enter S-PIN if PIN screen is showing (id=pin_entry)
             Required for Atlas UI-based remote start.
        """
        if not self.vw_email or not self.vw_password:
            log.error("AUTO_LOGIN: No credentials configured (vw_email/vw_password)")
            return

        def _tap(x, y, desc=""):
            log.info("AUTO_LOGIN: tap(%d, %d) %s", x, y, desc)
            subprocess.run(["adb", "shell", "su", "-c",
                            f"input tap {x} {y}"],
                           capture_output=True, timeout=10)
            time.sleep(1.5)

        def _input_text(text, desc=""):
            log.info("AUTO_LOGIN: input_text [%s]", desc)
            subprocess.run(["adb", "shell", "su", "-c",
                            f"input text {adb_escape(text)}"],
                           capture_output=True, timeout=10)
            time.sleep(1)

        def _swipe(x1, y1, x2, y2, ms=300):
            subprocess.run(
                ["adb", "shell", "su", "-c",
                 f"input swipe {x1} {y1} {x2} {y2} {ms}"],
                capture_output=True, timeout=10)
            time.sleep(1)

        def _keyevent(*keys):
            subprocess.run(["adb", "shell", "input", "keyevent", *keys],
                           capture_output=True, timeout=10)
            time.sleep(1)

        def _clear_text(existing, desc=""):
            """Delete text already in the focused field so we don't append."""
            if not existing:
                return
            log.info("AUTO_LOGIN: clearing %d pre-filled char(s) in %s field",
                     len(existing), desc)
            _keyevent("KEYCODE_MOVE_END")
            _keyevent(*(["KEYCODE_DEL"] * (len(existing) + 5)))

        def _wait_for_password_field(timeout=15, interval=3):
            """Poll until a real password field is on screen.
            Returns (xml, (cx, cy, bounds, attrs)) or (last_xml, None)."""
            start = time.time()
            last_xml = None
            while time.time() - start < timeout:
                time.sleep(interval)
                last_xml = self._dump_ui_xml()
                pwd = find_password_field(last_xml, self.vw_email)
                if pwd:
                    log.info("AUTO_LOGIN: password page ready after %.1fs",
                             time.time() - start)
                    return last_xml, pwd
            return last_xml, None

        def _get_activity():
            try:
                r = subprocess.run(
                    ["adb", "shell",
                     "dumpsys activity activities | grep -F mResumedActivity"],
                    capture_output=True, text=True, timeout=20)
                out = r.stdout.strip()
                if VW_PACKAGE in out:
                    return out
                return out if out else "unknown"
            except subprocess.TimeoutExpired:
                log.warning("AUTO_LOGIN: _get_activity timed out — continuing")
                return "unknown (timeout)"

        def _wait_for_ui_element(desc, timeout=20, interval=3, **kwargs):
            """Retry uiautomator dump until element appears. Returns (xml, True) or (last_xml, False)."""
            start = time.time()
            last_xml = None
            while time.time() - start < timeout:
                xml = self._dump_ui_xml()
                last_xml = xml
                elems = self._find_ui_elements(xml, **kwargs)
                if elems:
                    log.info("AUTO_LOGIN: wait_for_element found '%s' after %.1fs",
                             desc, time.time() - start)
                    return xml, True
                time.sleep(interval)
            log.warning("AUTO_LOGIN: wait_for_element timed out for '%s'", desc)
            return last_xml, False

        def _log_ui_elements(xml_str, label=""):
            """Log all clickable/focusable elements for debugging."""
            if not xml_str:
                log.info("UI_DUMP[%s]: No XML available", label)
                return
            import xml.etree.ElementTree as ET
            try:
                root = ET.fromstring(xml_str)
                count = 0
                for node in root.iter("node"):
                    a = node.attrib
                    txt = a.get("text", "")
                    desc = a.get("content-desc", "")
                    rid = a.get("resource-id", "")
                    cls = a.get("class", "")
                    clickable = a.get("clickable", "false")
                    bounds = a.get("bounds", "")
                    if txt and "EditText" in cls:
                        # Whatever was typed: password, S-PIN or email
                        txt = f"<{len(txt)} chars>"
                    if txt or desc or clickable == "true":
                        log.info("UI[%s] %s bounds=%s click=%s text='%s' desc='%s' id='%s'",
                                 label, cls.split(".")[-1] if cls else "",
                                 bounds, clickable, txt[:40], desc[:40], rid[:60])
                        count += 1
                        if count > 40:
                            log.info("UI[%s] ... (%d+ elements, truncated)", label, count)
                            break
            except Exception as e:
                log.warning("UI[%s] parse error: %s", label, e)

        try:
            log.info("AUTO_LOGIN: ====== Starting automated login flow ======")
            self._last_login_screen_seen = datetime.now()  # v1.59.0: app needs login (logged out)

            # Step 1: Force-stop app (preserve app data — never pm clear)
            log.info("AUTO_LOGIN: Step 1 — Force-stopping app (no data wipe)...")
            subprocess.run(
                ["adb", "shell", "am", "force-stop", VW_PACKAGE],
                capture_output=True, timeout=10,
            )
            time.sleep(2)

            # Step 1b: Pre-grant permissions to avoid dialogs after login
            log.info("AUTO_LOGIN: Step 1b — Pre-granting permissions...")
            for perm in ["ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
                         "POST_NOTIFICATIONS"]:
                subprocess.run(
                    ["adb", "shell", "pm", "grant", VW_PACKAGE,
                     f"android.permission.{perm}"],
                    capture_output=True, timeout=10)

            # Step 2: Wake screen
            log.info("AUTO_LOGIN: Step 2 — Waking screen...")
            subprocess.run(["adb", "shell", "su", "-c", "input keyevent KEYCODE_WAKEUP"],
                           capture_output=True, timeout=10)
            time.sleep(1)
            _swipe(360, 1400, 360, 600, 300)  # Swipe up to dismiss lock screen
            time.sleep(2)

            # Step 3: Launch app WITH Frida spawn-gating so hooks capture
            # the OIDC token exchange during login (not just after).
            log.info("AUTO_LOGIN: Step 3 — Spawn-gating VW app with Frida hooks...")
            frida_spawn_ok = self._attach_frida_safe(timeout=60)
            if frida_spawn_ok:
                log.info("AUTO_LOGIN: Step 3 — Frida spawn-gate OK — hooks active from app start")
            else:
                log.warning("AUTO_LOGIN: Step 3 — Frida spawn-gate failed, falling back to plain launch")
                subprocess.run(
                    ["adb", "shell", "am", "start",
                     "-a", "android.intent.action.MAIN",
                     "-c", "android.intent.category.LAUNCHER",
                     VW_PACKAGE],
                    capture_output=True, timeout=10)
            time.sleep(10)  # Wait for splash/welcome

            # v1.55.1: Verify VW app is actually in the foreground.
            # If another app (e.g. Clock alarm settings) is on top,
            # the UI dumps will show that app's elements instead of
            # VW's login screen, and all searches will fail.
            activity = _get_activity()
            log.info("AUTO_LOGIN: After launch, activity: %s", activity)
            fg = self._get_foreground_activity() or ""
            if VW_PACKAGE not in fg:
                log.warning("AUTO_LOGIN: VW app NOT in foreground! "
                            "fg=%s — clearing and relaunching", fg)
                # Press HOME to dismiss whatever app is on top
                subprocess.run(
                    ["adb", "shell", "input", "keyevent", "KEYCODE_HOME"],
                    capture_output=True, timeout=10)
                time.sleep(2)
                # Relaunch VW with force-stop flag
                subprocess.run(
                    ["adb", "shell", "am", "start", "-S", "-W",
                     "-a", "android.intent.action.MAIN",
                     "-c", "android.intent.category.LAUNCHER",
                     VW_PACKAGE],
                    capture_output=True, timeout=30)
                time.sleep(8)
                # Retry foreground check up to 3 times
                for fg_retry in range(3):
                    fg = self._get_foreground_activity() or ""
                    if VW_PACKAGE in fg:
                        log.info("AUTO_LOGIN: VW app now in "
                                 "foreground (retry %d)", fg_retry)
                        break
                    log.warning("AUTO_LOGIN: VW still not in fg "
                                "(retry %d): %s", fg_retry, fg)
                    # Press BACK to dismiss any overlay, then relaunch
                    subprocess.run(
                        ["adb", "shell", "input", "keyevent",
                         "KEYCODE_BACK"],
                        capture_output=True, timeout=10)
                    time.sleep(1)
                    subprocess.run(
                        ["adb", "shell", "am", "start", "-W",
                         "-a", "android.intent.action.MAIN",
                         "-c", "android.intent.category.LAUNCHER",
                         VW_PACKAGE],
                        capture_output=True, timeout=30)
                    time.sleep(8)
                else:
                    log.error("AUTO_LOGIN: Could not bring VW app "
                              "to foreground after 3 retries — "
                              "aborting login flow")
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/auto_login",
                        json.dumps({"status": "error",
                                    "msg": "VW app not in foreground"
                                           " — another app blocking"}),
                    )
                    return
                self._dismiss_system_dialogs()
                self._dismiss_vw_alert_dialogs()

            # Step 4: Dismiss welcome/splash screen(s)
            # The app shows "We ride with Canada" splash. Tap through it.
            log.info("AUTO_LOGIN: Step 4 — Dismissing welcome screen(s)...")
            for attempt in range(3):
                xml = self._dump_ui_xml()

                # v1.55.1: Sanity-check that this XML belongs to VW,
                # not a stray app.  If VW package isn't anywhere in
                # the XML AND the foreground isn't VW, skip this
                # iteration and relaunch.
                fg_check = self._get_foreground_activity() or ""
                if (xml and VW_PACKAGE not in xml
                        and VW_PACKAGE not in fg_check):
                    log.warning("AUTO_LOGIN: UI XML does not belong "
                                "to VW app (attempt %d) — relaunching",
                                attempt)
                    subprocess.run(
                        ["adb", "shell", "input", "keyevent",
                         "KEYCODE_HOME"],
                        capture_output=True, timeout=10)
                    time.sleep(1)
                    subprocess.run(
                        ["adb", "shell", "am", "start", "-S", "-W",
                         "-a", "android.intent.action.MAIN",
                         "-c", "android.intent.category.LAUNCHER",
                         VW_PACKAGE],
                        capture_output=True, timeout=30)
                    time.sleep(8)
                    continue

                _log_ui_elements(xml, f"screen_{attempt}")

                # Check if we've reached the native login screen (has loginButton)
                login_elems = self._find_ui_elements(xml, resource_id="loginButton")
                if login_elems:
                    log.info("AUTO_LOGIN: Found loginButton — on native login screen")
                    break

                # Check if we've already reached the WebView
                act = _get_activity()
                if "AzsCallback" in act:
                    log.info("AUTO_LOGIN: Already on WebView, skipping to email entry")
                    break

                # Try to dismiss whatever screen we're on
                tapped = False
                # Try common button texts
                for btn_text in ["Let's Go", "Get Started", "Continue", "Next",
                                 "Accept", "OK", "Log in"]:
                    if self._tap_element(xml, f"dismiss:{btn_text}", text=btn_text):
                        tapped = True
                        time.sleep(3)
                        break

                if not tapped:
                    # Try any clickable Button element
                    btn_elems = self._find_ui_elements(xml, class_name="android.widget.Button")
                    if btn_elems:
                        cx, cy, bounds, attrs = btn_elems[0]
                        log.info("AUTO_LOGIN: tapping first Button(%d,%d) text='%s'",
                                 cx, cy, attrs.get("text", "")[:30])
                        subprocess.run(["adb", "shell", "su", "-c",
                                        f"input tap {cx} {cy}"],
                                       capture_output=True, timeout=10)
                        tapped = True
                        time.sleep(3)

                if not tapped:
                    # Fallback: swipe up to dismiss
                    log.info("AUTO_LOGIN: No button found, swiping up...")
                    _swipe(360, 1200, 360, 400, 300)
                    time.sleep(3)

                # Handle permission dialogs
                xml = self._dump_ui_xml()
                for perm_text in ["While using the app", "Allow", "ALLOW",
                                  "While using", "Only this time"]:
                    if self._tap_element(xml, f"perm:{perm_text}", text=perm_text):
                        time.sleep(2)
                        xml = self._dump_ui_xml()  # Re-dump after permission
                        break

            # Step 5: Tap "Log in" on native login screen
            log.info("AUTO_LOGIN: Step 5 — Tapping native 'Log in' button...")
            # v1.55.1: One final foreground check before blind taps
            fg_pre5 = self._get_foreground_activity() or ""
            if VW_PACKAGE not in fg_pre5:
                log.warning("AUTO_LOGIN: VW not in fg before Step 5 "
                            "(%s) — relaunching", fg_pre5)
                subprocess.run(
                    ["adb", "shell", "am", "start", "-S", "-W",
                     "-a", "android.intent.action.MAIN",
                     "-c", "android.intent.category.LAUNCHER",
                     VW_PACKAGE],
                    capture_output=True, timeout=30)
                time.sleep(10)
            xml = self._dump_ui_xml()
            _log_ui_elements(xml, "native_login")

            # Primary: find by resource_id (most reliable)
            login_tapped = self._tap_element(xml, "loginButton", resource_id="loginButton")
            if not login_tapped:
                # Secondary: find by text
                for btn_text in ["Log in", "Log In", "Login", "Sign In"]:
                    if self._tap_element(xml, f"login:{btn_text}", text=btn_text):
                        login_tapped = True
                        break
            if not login_tapped:
                # Fallback: tap center of screen where button typically is (360, 935)
                _tap(360, 935, "Log in button fallback")

            time.sleep(5)  # Wait for WebView to start loading

            # Step 6: Wait for WebView to render email input
            log.info("AUTO_LOGIN: Step 6 — Waiting for OIDC email page...")

            # Wait for WebView content to appear (retry dumps)
            xml, found = _wait_for_ui_element(
                "email input", timeout=25, interval=3,
                resource_id="input_email")

            if not found:
                # Try EditText as fallback
                xml, found = _wait_for_ui_element(
                    "any EditText", timeout=10, interval=2,
                    class_name="android.widget.EditText")

            _log_ui_elements(xml, "oidc_email_page")

            # Tap email input field
            email_searches = [
                {"resource_id": "input_email"},
                {"class_name": "android.widget.EditText"},
                {"resource_id": "email"},
            ]
            email_prefill = ""
            for search in email_searches:
                hits = [e for e in self._find_ui_elements(xml, **search)
                        if bounds_tappable(e[2])]
                if hits:
                    email_prefill = hits[0][3].get("text", "")
                    break
            email_tapped = False
            for search in email_searches:
                if self._tap_element(xml, "email field", **search):
                    email_tapped = True
                    break
            if not email_tapped:
                # Known fallback coords from UI dump: email at [56,799][665,869] → center(360,834)
                _tap(360, 834, "email field fallback (known coords)")

            time.sleep(1)
            _clear_text(email_prefill, "email")
            _input_text(self.vw_email, "email")
            time.sleep(1)

            # v1.58.1: Advance past the email page and CONFIRM the password
            # page is up before typing the password anywhere.  With the soft
            # keyboard open, uiautomator can report the Next button as a
            # zero-height node at the keyboard's top edge; tapping it missed,
            # the page never advanced, and the old "any EditText" fallback
            # then typed the password into the email field.
            pwd = None
            for next_attempt in (1, 2):
                self._hide_keyboard()
                xml = self._dump_ui_xml()
                next_tapped = False
                if next_attempt == 1:
                    for search in [
                        {"resource_id": "next-btn"},
                        {"text": "Next"},
                    ]:
                        if self._tap_element(xml, "Next button", **search):
                            next_tapped = True
                            break
                else:
                    # Re-focus the email field so Enter goes to the form
                    for search in email_searches:
                        if self._tap_element(xml, "email field (refocus)", **search):
                            time.sleep(1)
                            break
                if not next_tapped:
                    log.info("AUTO_LOGIN: submitting email page with Enter "
                             "(attempt %d)", next_attempt)
                    _keyevent("KEYCODE_ENTER")

                # Step 7: Wait for the password page
                log.info("AUTO_LOGIN: Step 7 — Waiting for password page "
                         "(attempt %d)...", next_attempt)
                xml, pwd = _wait_for_password_field(timeout=15, interval=3)
                if pwd:
                    break
                log.warning("AUTO_LOGIN: still on email page after "
                            "attempt %d", next_attempt)

            _log_ui_elements(xml, "oidc_password_page")

            if not pwd:
                log.error("AUTO_LOGIN: email page did not advance — aborting "
                          "before entering the password")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/auto_login",
                    json.dumps({"status": "error",
                                "msg": "OIDC email page did not advance "
                                       "to password page"}),
                )
                return

            log.info("AUTO_LOGIN: Step 7 — Entering password...")
            cx, cy, bounds, attrs = pwd
            log.info("AUTO_LOGIN: password field [%s] id='%s' password=%s",
                     bounds, attrs.get("resource-id", "")[-40:],
                     attrs.get("password", "?"))
            _tap(cx, cy, "password field")
            _clear_text(attrs.get("text", ""), "password")
            _input_text(self.vw_password, "password")
            time.sleep(1)

            # Submit login — try Next/Login button (tappable only), else Enter
            self._hide_keyboard()
            xml = self._dump_ui_xml()
            _log_ui_elements(xml, "after_password")
            submit_tapped = False
            for search in [
                {"resource_id": "next-btn"},
                {"text": "Next"},
                {"text": "Sign In"},
                {"text": "Log In"},
                {"text": "Login"},
            ]:
                if self._tap_element(xml, "submit button", **search):
                    submit_tapped = True
                    break
            if not submit_tapped:
                refocus = find_password_field(xml, self.vw_email)
                if refocus:
                    _tap(refocus[0], refocus[1], "password field (refocus)")
                log.info("AUTO_LOGIN: submitting password page with Enter")
                _keyevent("KEYCODE_ENTER")

            log.info("AUTO_LOGIN: Waiting for OIDC redirect...")
            time.sleep(30)  # Wait for OIDC redirect + app load (30s for slow connections)

            activity = _get_activity()
            log.info("AUTO_LOGIN: After sign-in, activity: %s", activity)

            # Step 8: Frida was attached in Step 3 (spawn-gate). Just verify
            # hooks are still alive and wait for token capture.
            log.info("AUTO_LOGIN: Step 8 — Verifying Frida hooks still active...")
            time.sleep(5)
            if self.session is None or self.script is None:
                log.warning("AUTO_LOGIN: Step 8 — Frida session lost! Reattaching to running app...")
                frida_ok = self._attach_frida_running()
                if not frida_ok:
                    log.warning("AUTO_LOGIN: Running attach failed — spawn-gate fallback (will kill app)...")
                    time.sleep(3)
                    frida_ok = self._attach_frida_safe(timeout=60)
                    if not frida_ok:
                        log.error("AUTO_LOGIN: Frida attach failed completely")
            else:
                log.info("AUTO_LOGIN: Step 8 — Frida session alive, hooks should have captured tokens")

            # Wait for any pending API calls to complete
            log.info("AUTO_LOGIN: Waiting 15s for final API calls...")
            time.sleep(15)

            # Check if we got a fresh token (check expiry, not just presence)
            now = datetime.now()
            token_fresh = (self.global_expiry and
                           self.global_expiry > now)
            if token_fresh:
                log.info("AUTO_LOGIN: SUCCESS — fresh token! "
                         "(exp %s)", self.global_expiry.strftime("%H:%M"))
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/auto_login",
                    json.dumps({"status": "success",
                                "msg": "Fresh token captured"}),
                )
            else:
                log.warning("AUTO_LOGIN: Token still expired "
                            "(exp %s). Trying direct IDP refresh...",
                            self.global_expiry.strftime("%H:%M")
                            if self.global_expiry else "none")
                # Try direct refresh with captured code_verifier
                if self.refresh_token and self.code_verifier:
                    if self._direct_idp_refresh():
                        log.info("AUTO_LOGIN: Direct IDP refresh "
                                 "succeeded!")
                    else:
                        log.warning("AUTO_LOGIN: Direct IDP refresh "
                                    "also failed")
                elif self.code_verifier:
                    log.warning("AUTO_LOGIN: Have code_verifier but "
                                "no refresh_token — can't refresh")
                else:
                    log.warning("AUTO_LOGIN: No code_verifier or "
                                "refresh_token captured")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/auto_login",
                    json.dumps({"status": "no_fresh_token",
                                "msg": "Login completed but token "
                                       "not refreshed"}),
                )

            # Step 9: Enter S-PIN if the PIN screen is showing
            # After successful OIDC login, the app may show a PIN entry
            # screen before becoming fully functional.  The Atlas remote
            # start requires the UI to be fully usable, so we auto-enter
            # the S-PIN from the relay config.
            if self.vw_spin:
                log.info("AUTO_LOGIN: Step 9 — Checking for S-PIN entry screen...")
                time.sleep(5)  # Let the app UI settle after Frida reattach
                xml = self._dump_ui_xml()
                pin_elems = self._find_ui_elements(
                    xml, resource_id="pin_entry")
                pin_title = self._find_ui_elements(
                    xml, resource_id="title_pin_management")
                if pin_elems or pin_title:
                    log.info("AUTO_LOGIN: PIN screen detected — "
                             "entering S-PIN...")
                    # Tap the first PIN entry field to focus it
                    if pin_elems:
                        cx, cy, bounds, attrs = pin_elems[0]
                        log.info("AUTO_LOGIN: tap_pin_field(%d,%d) "
                                 "bounds=%s", cx, cy, bounds)
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             f"input tap {cx} {cy}"],
                            capture_output=True, timeout=10)
                    else:
                        # Fallback: tap where PIN field usually is
                        log.info("AUTO_LOGIN: tap_pin_field(540,900) "
                                 "fallback coords")
                        subprocess.run(
                            ["adb", "shell", "su", "-c",
                             "input tap 540 900"],
                            capture_output=True, timeout=10)
                    time.sleep(0.5)

                    # Type the S-PIN
                    log.info("AUTO_LOGIN: Entering S-PIN (%d digits)",
                             len(self.vw_spin))
                    subprocess.run(
                        ["adb", "shell", "su", "-c",
                         f"input text {self.vw_spin}"],
                        capture_output=True, timeout=10)
                    time.sleep(3)

                    # Verify we left the PIN screen
                    xml2 = self._dump_ui_xml()
                    pin_still = self._find_ui_elements(
                        xml2, resource_id="pin_entry")
                    if pin_still:
                        log.warning("AUTO_LOGIN: PIN screen still "
                                    "showing — trying confirm button")
                        # Try tapping a confirm/submit button
                        # (matches the strategy in SPIN_ENTRY)
                        pin_confirmed = False
                        for btn in [{"resource_id": "button_ok"},
                                    {"text": "Confirm"},
                                    {"text": "Verify"},
                                    {"text": "OK"},
                                    {"text": "Submit"},
                                    {"text": "Done"},
                                    {"text": "Next"},
                                    {"text": "CONFIRM"},
                                    {"text": "VERIFY"}]:
                            if self._tap_element(
                                    xml2, "PIN confirm", **btn):
                                pin_confirmed = True
                                time.sleep(3)
                                break
                        if not pin_confirmed:
                            # Fallback: press Enter key (same
                            # as SPIN_ENTRY fallback)
                            log.info("AUTO_LOGIN: No confirm "
                                     "button found — pressing "
                                     "Enter as fallback")
                            subprocess.run(
                                ["adb", "shell", "su", "-c",
                                 "input keyevent ENTER"],
                                capture_output=True, timeout=10)
                            time.sleep(3)
                        # Final check
                        xml3 = self._dump_ui_xml()
                        pin_final = self._find_ui_elements(
                            xml3, resource_id="pin_entry")
                        if pin_final:
                            log.warning("AUTO_LOGIN: PIN entry may "
                                        "have failed — screen still "
                                        "showing PIN fields")
                        else:
                            log.info("AUTO_LOGIN: PIN accepted after "
                                     "confirm tap — app fully "
                                     "functional")
                    else:
                        log.info("AUTO_LOGIN: PIN accepted — app "
                                 "fully functional")

                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/auto_login",
                        json.dumps({"status": "pin_entered",
                                    "msg": "S-PIN entered "
                                           "successfully"}))
                else:
                    log.info("AUTO_LOGIN: No PIN screen detected — "
                             "app already past PIN entry or PIN "
                             "not required")

        except Exception as e:
            log.error("AUTO_LOGIN: Failed: %s", e)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/auto_login",
                json.dumps({"status": "error", "msg": str(e)}),
            )

    # ── Phone health monitoring ──────────────────────────────────────
    def _check_phone_health(self):
        """Check if the phone is reachable, booted, and not in rescue mode.
        Returns a dict with health info, or None if phone unreachable."""
        try:
            result = subprocess.run(
                ["adb", "shell",
                 "getprop sys.boot_completed; "
                 "getprop sys.rescue_boot_count; "
                 "service list 2>/dev/null | wc -l; "
                 "ip addr show wlan0 2>&1 | grep -c 'inet '"],
                capture_output=True, text=True, timeout=15,
            )
            if result.returncode != 0:
                return None
            lines = result.stdout.strip().splitlines()
            if len(lines) < 4:
                return None
            return {
                "boot_completed": lines[0].strip() == "1",
                "rescue_boot_count": int(lines[1].strip() or "0"),
                "service_count": int(lines[2].strip() or "0"),
                "has_wifi": int(lines[3].strip() or "0") > 0,
            }
        except (subprocess.TimeoutExpired, Exception) as e:
            log.debug("Phone health check failed: %s", e)
            return None

    def _is_phone_in_trouble(self, health):
        """Determine if the phone needs intervention."""
        if health is None:
            return True, "unreachable"
        if health["rescue_boot_count"] > 0 and health["service_count"] < 100:
            return True, "rescue_mode"
        if not health["boot_completed"]:
            return True, "not_booted"
        if health["service_count"] < 100:
            return True, "low_services"
        return False, "ok"

    def _auto_recover_phone(self, reason):
        """Attempt automatic recovery when phone is stuck in rescue/boot-loop."""
        if self._phone_recovery_in_progress:
            log.info("PHONE RECOVERY: Already in progress, skipping")
            return

        self._phone_recovery_in_progress = True
        log.warning("PHONE RECOVERY: Starting auto-recovery (reason: %s)", reason)

        try:
            if reason in ("rescue_mode", "low_services", "not_booted"):
                # Step 1: Disable zygisk in Magisk DB to break the boot loop
                log.info("PHONE RECOVERY: Disabling zygisk in Magisk DB...")
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "magisk --sqlite \"UPDATE settings SET value=0 WHERE key='zygisk'\""],
                    capture_output=True, text=True, timeout=15,
                )

                # Step 2: Clean bootloop markers
                log.info("PHONE RECOVERY: Cleaning bootloop markers...")
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "rm -f /data/adb/@bootloop /data/adb/bootloop0 "
                     "/data/adb/zygisk /data/adb/zygisk."],
                    capture_output=True, text=True, timeout=15,
                )

                # Step 3: Reboot using sysrq (most reliable in rescue mode)
                log.info("PHONE RECOVERY: Rebooting phone via sysrq...")
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "echo b > /proc/sysrq-trigger"],
                    capture_output=True, text=True, timeout=10,
                )

                # Step 4: Wait for phone to come back
                log.info("PHONE RECOVERY: Waiting for phone to reboot...")
                try:
                    subprocess.run(
                        ["adb", "wait-for-device"],
                        capture_output=True, timeout=120,
                    )
                    time.sleep(30)  # let boot finish
                except subprocess.TimeoutExpired:
                    log.error("PHONE RECOVERY: Phone did not come back after reboot")
                    self._phone_recovery_in_progress = False
                    return

                # Step 5: Check if phone booted cleanly
                health = self._check_phone_health()
                in_trouble, new_reason = self._is_phone_in_trouble(health)

                if in_trouble:
                    log.error("PHONE RECOVERY: Phone still in trouble after zygisk disable (%s)", new_reason)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/phone_health",
                        json.dumps({"status": "recovery_failed", "reason": new_reason}),
                        retain=True,
                    )
                    self._phone_recovery_in_progress = False
                    return

                # Step 6: Phone booted cleanly — re-enable zygisk
                log.info("PHONE RECOVERY: Phone booted cleanly! Re-enabling zygisk...")
                subprocess.run(
                    ["adb", "shell", "su", "-c",
                     "magisk --sqlite \"UPDATE settings SET value=1 WHERE key='zygisk'\""],
                    capture_output=True, text=True, timeout=15,
                )

                # Step 7: Check if modules are still installed
                mod_result = subprocess.run(
                    ["adb", "shell", "su", "-c", "ls /data/adb/modules/"],
                    capture_output=True, text=True, timeout=10,
                )
                modules = mod_result.stdout.strip().splitlines() if mod_result.returncode == 0 else []
                expected = {"rezygisk", "playintegrityfix", "tricky_store"}
                installed = set(modules)
                missing = expected - installed

                if missing:
                    log.warning("PHONE RECOVERY: Missing modules after recovery: %s "
                                "(need manual reinstall)", missing)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/phone_health",
                        json.dumps({
                            "status": "recovered_partial",
                            "missing_modules": list(missing),
                            "message": "Phone booted but some Magisk modules need reinstall. Rebooting with what we have.",
                        }),
                        retain=True,
                    )
                else:
                    log.info("PHONE RECOVERY: All modules present")

                # Step 8: Final reboot with zygisk re-enabled
                log.info("PHONE RECOVERY: Final reboot with zygisk enabled...")
                subprocess.run(
                    ["adb", "shell", "su", "-c", "setprop sys.powerctl reboot"],
                    capture_output=True, text=True, timeout=10,
                )
                try:
                    subprocess.run(["adb", "wait-for-device"], capture_output=True, timeout=120)
                    time.sleep(45)  # let boot + modules initialize
                except subprocess.TimeoutExpired:
                    pass

                # Verify final state
                health = self._check_phone_health()
                in_trouble, final_reason = self._is_phone_in_trouble(health)
                if not in_trouble:
                    log.info("PHONE RECOVERY: SUCCESS — phone fully recovered")
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/phone_health",
                        json.dumps({"status": "recovered", "service_count": health["service_count"]}),
                        retain=True,
                    )
                    self._phone_down_since = None
                    self._phone_down_notified = False
                    # Re-attach Frida
                    try:
                        self._ensure_frida_server()
                        self._attach_frida_safe(timeout=60)
                    except Exception as e:
                        log.warning("PHONE RECOVERY: Frida re-attach failed: %s", e)
                else:
                    log.error("PHONE RECOVERY: Phone still in trouble after full recovery attempt: %s", final_reason)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/phone_health",
                        json.dumps({"status": "recovery_failed", "reason": final_reason}),
                        retain=True,
                    )

            elif reason == "unreachable":
                # Phone completely gone — not much we can do except notify
                log.warning("PHONE RECOVERY: Phone unreachable — cannot auto-recover")

        except Exception as e:
            log.error("PHONE RECOVERY: Error during recovery: %s", e)
        finally:
            self._phone_recovery_in_progress = False

    def _refresh_google_account(self):
        """Remove and re-add the Google account to fix stale Play Services credentials.

        Stale Google credentials cause Finsky to throw IntegrityException internally,
        which makes Play Integrity fall back to basic-only mode (BASIC instead of
        STRONG/DEVICE). Removing and re-adding the account forces fresh credential
        negotiation and restores full PI capability.

        Flow: Settings → Accounts → Google → Remove → Add Account → Google → sign in.
        Uses uiautomator for element finding, with coordinate fallbacks for known
        Moto G Pure (720x1600) layout positions.
        """
        if not self.google_email or not self.google_password:
            log.error("GOOGLE_REFRESH: No google_email/google_password configured")
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/google_refresh",
                json.dumps({"status": "error", "reason": "no credentials configured"}))
            return

        log.info("GOOGLE_REFRESH: ====== Starting Google account refresh ======")
        # Pause the keepalive/auto-login loop so it doesn't relaunch the VW app
        # and steal the screen while we drive Settings.
        self._maintenance.set()
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "on", retain=True)
        # Reset any stale 2FA code from a previous run.
        self._twofa_code = None
        self._twofa_event.clear()
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/google_refresh",
            json.dumps({"status": "started"}))

        def _adb_cmd(cmd_str, timeout=10):
            try:
                r = subprocess.run(
                    ["adb", "shell", "su", "-c", cmd_str],
                    capture_output=True, text=True, timeout=timeout)
                return r.stdout.strip()
            except Exception as e:
                log.warning("GOOGLE_REFRESH: adb cmd failed: %s", e)
                return ""

        def _tap(x, y, desc=""):
            log.info("GOOGLE_REFRESH: tap(%d, %d) %s", x, y, desc)
            _adb_cmd(f"input tap {x} {y}")
            time.sleep(1.5)

        def _input_text_raw(text):
            """Type text without escaping — use for password fields where
            special chars need to go through as-is."""
            _adb_cmd(f"input text '{text}'")

        try:
            # Wake screen first
            self._wake_screen()
            time.sleep(1)

            # Stop the VW app from relaunching and stealing focus while we drive
            # the Settings UI. Disable AND force-stop — a lingering EntryActivity
            # window keeps focus over Settings otherwise. Re-enabled in finally.
            _adb_cmd(f"pm disable {VW_PACKAGE}")
            _adb_cmd(f"am force-stop {VW_PACKAGE}")
            _adb_cmd("input keyevent KEYCODE_HOME")
            time.sleep(1)

            # ── Phase 1: Remove existing Google account ──
            log.info("GOOGLE_REFRESH: Phase 1 — Removing existing Google account")

            # Check how many accounts exist
            account_check = _adb_cmd("dumpsys account | grep -c 'Account.*type=com.google'")
            log.info("GOOGLE_REFRESH: Current Google account count: %s", account_check)

            if account_check.strip() == "0":
                log.info("GOOGLE_REFRESH: No Google account to remove, skipping to add")
            else:
                # Open "Passwords & accounts" directly (SYNC_SETTINGS opens the
                # Google Account hub on Android 12, which has no Remove button).
                # The activity name contains a '$' that does not survive the
                # adb->su->sh escaping layers reliably, so base64-wrap the launch.
                import base64 as _b64
                _launch = ("am start -n 'com.android.settings/"
                           "com.android.settings.Settings$AccountDashboardActivity'")
                _enc = _b64.b64encode(_launch.encode()).decode()
                _adb_cmd(f"echo {_enc} | base64 -d | sh")
                time.sleep(3)

                # Tap the account row (email under "Accounts for Owner"). There can
                # be a matching email in the Passwords section higher up, so choose
                # the LOWEST matching row (the accounts section is below passwords).
                xml = self._dump_ui_xml()
                elems = self._find_ui_elements(xml, text=self.google_email)
                if elems:
                    elems.sort(key=lambda e: e[1])  # by cy ascending
                    cx, cy, _, _ = elems[-1]
                    _tap(cx, cy, f"account {self.google_email}")
                else:
                    log.warning("GOOGLE_REFRESH: account row not found — scrolling")
                    _adb_cmd("input swipe 540 1800 540 750 300")
                    time.sleep(1)
                    xml = self._dump_ui_xml()
                    elems = self._find_ui_elements(xml, text=self.google_email)
                    if elems:
                        elems.sort(key=lambda e: e[1])
                        cx, cy, _, _ = elems[-1]
                        _tap(cx, cy, f"account {self.google_email} (after scroll)")
                    else:
                        _tap(490, 1508, "account row (fallback 1080x2400)")
                time.sleep(2)

                # Find and tap "Remove account" button
                xml = self._dump_ui_xml()
                elems = self._find_ui_elements(xml, text="Remove account")
                if elems:
                    cx, cy, _, _ = elems[0]
                    _tap(cx, cy, "Remove account button")
                else:
                    log.warning("GOOGLE_REFRESH: 'Remove account' not found, scrolling down")
                    _adb_cmd("input swipe 540 1800 540 600 300")
                    time.sleep(1)
                    xml = self._dump_ui_xml()
                    elems = self._find_ui_elements(xml, text="Remove account")
                    if elems:
                        cx, cy, _, _ = elems[0]
                        _tap(cx, cy, "Remove account (after scroll)")
                    else:
                        log.error("GOOGLE_REFRESH: Cannot find 'Remove account' — aborting")
                        self.mqttc.publish(
                            f"{MQTT_TOPIC_PREFIX}/google_refresh",
                            json.dumps({"status": "error", "reason": "remove button not found"}))
                        return
                time.sleep(2)

                # Confirm removal in dialog — look for "Remove account" button in dialog
                xml = self._dump_ui_xml()
                elems = self._find_ui_elements(xml, text="Remove account")
                if elems:
                    cx, cy, _, _ = elems[0]
                    _tap(cx, cy, "Confirm remove account")
                else:
                    # Try "OK" or "Remove" as fallback
                    for btn_text in ["OK", "Remove", "REMOVE"]:
                        elems = self._find_ui_elements(xml, text=btn_text)
                        if elems:
                            cx, cy, _, _ = elems[0]
                            _tap(cx, cy, f"Confirm ({btn_text})")
                            break
                time.sleep(3)

                # Verify removal
                account_check = _adb_cmd("dumpsys account | grep -c 'Account.*type=com.google'")
                log.info("GOOGLE_REFRESH: Account count after removal: %s", account_check)
                if account_check.strip() != "0":
                    log.warning("GOOGLE_REFRESH: Account may not have been removed (count=%s)",
                                account_check.strip())

            # ── Phase 2: Add Google account ──
            log.info("GOOGLE_REFRESH: Phase 2 — Adding Google account")

            # Go home first to clear any leftover settings screens
            _adb_cmd("input keyevent KEYCODE_HOME")
            time.sleep(2)

            # Open Add Account settings
            _adb_cmd("am start -a android.settings.ADD_ACCOUNT_SETTINGS")
            time.sleep(3)

            # Tap "Google" in account type list (~180, 485 on Moto G Pure)
            xml = self._dump_ui_xml()
            elems = self._find_ui_elements(xml, text="Google")
            if elems:
                cx, cy, _, _ = elems[0]
                _tap(cx, cy, "Google account type")
            else:
                _tap(280, 485, "Google account type (fallback 1080x2400)")
            time.sleep(5)

            # Wait for email field to appear (Google sign-in)
            email_field_coords = None
            for attempt in range(6):
                xml = self._dump_ui_xml()
                # Look for the email EditText by resource-id first
                elems = self._find_ui_elements(xml, resource_id="identifierId")
                if elems:
                    email_field_coords = (elems[0][0], elems[0][1])
                    log.info("GOOGLE_REFRESH: Email field found at (%d,%d) attempt %d",
                             elems[0][0], elems[0][1], attempt)
                    break
                # Also check for sign-in page presence
                elems = self._find_ui_elements(xml, text="Email or phone")
                if not elems:
                    elems = self._find_ui_elements(xml, text="Sign in")
                if elems:
                    log.info("GOOGLE_REFRESH: Sign-in page detected (attempt %d)", attempt)
                    # Try one more time to find the email field
                    elems2 = self._find_ui_elements(xml, resource_id="identifierId")
                    if elems2:
                        email_field_coords = (elems2[0][0], elems2[0][1])
                    break
                log.info("GOOGLE_REFRESH: Waiting for sign-in page (attempt %d)...", attempt)
                time.sleep(3)

            # Tap the email field — use detected coords or fallback for 1080x2400
            if email_field_coords:
                _tap(email_field_coords[0], email_field_coords[1], "email field (detected)")
            else:
                _tap(540, 852, "email field (fallback 1080x2400)")

            time.sleep(1)

            # Type email and immediately press Enter (avoids autocomplete mangling)
            escaped_email = self.google_email.replace("@", "\\@")
            _adb_cmd(f"input text {escaped_email}")
            time.sleep(0.3)
            _adb_cmd("input keyevent 66")  # Enter
            log.info("GOOGLE_REFRESH: Email entered, waiting for password page")
            time.sleep(8)

            # Wait for password field
            pw_field_coords = None
            for attempt in range(6):
                xml = self._dump_ui_xml()
                elems = self._find_ui_elements(xml, resource_id="password")
                if elems:
                    pw_field_coords = (elems[0][0], elems[0][1])
                    log.info("GOOGLE_REFRESH: Password field found at (%d,%d)", elems[0][0], elems[0][1])
                    break
                elems = self._find_ui_elements(xml, text="Enter your password")
                if elems:
                    log.info("GOOGLE_REFRESH: Password page detected (attempt %d)", attempt)
                    # Try to find the actual input field
                    elems2 = self._find_ui_elements(xml, resource_id="password")
                    if not elems2:
                        elems2 = self._find_ui_elements(xml, resource_id="passwordInput")
                    if elems2:
                        pw_field_coords = (elems2[0][0], elems2[0][1])
                    break
                time.sleep(3)

            # Tap the password field — use detected coords or fallback for 1080x2400
            if pw_field_coords:
                _tap(pw_field_coords[0], pw_field_coords[1], "password field (detected)")
            else:
                _tap(540, 852, "password field (fallback 1080x2400)")

            # Type password — NO trailing dot fix for password fields
            _adb_cmd(f"input text {self.google_password}")
            time.sleep(0.3)
            _adb_cmd("input keyevent 66")  # Enter immediately
            log.info("GOOGLE_REFRESH: Password entered, waiting for result")
            time.sleep(10)

            # Handle post-login screens (2FA, I agree, Don't back up, etc.)
            for screen_attempt in range(8):
                xml = self._dump_ui_xml()
                if not xml:
                    time.sleep(3)
                    continue

                # ── 2-Step Verification / "Verify it's you" challenge ──
                twofa_texts = [
                    "2-Step Verification", "2-step Verification", "2-step verification",
                    "Verify it's you", "Verify it’s you", "Enter code", "Enter the code",
                    "verification code", "Get a verification code", "Enter your code",
                    "Couldn't verify", "Couldn’t verify", "Confirm your recovery",
                    "Enter a code", "G-",
                ]
                if any(self._find_ui_elements(xml, text=t) for t in twofa_texts):
                    code = self._await_twofa_code(xml, _adb_cmd, _tap)
                    if code is None:
                        self.mqttc.publish(
                            f"{MQTT_TOPIC_PREFIX}/google_refresh",
                            json.dumps({"status": "error",
                                        "reason": "2fa timeout — no code entered in time"}))
                        _adb_cmd("input keyevent KEYCODE_HOME")
                        return
                    time.sleep(6)  # let Google validate the code, then re-scan
                    continue

                # Check for "I agree" button
                elems = self._find_ui_elements(xml, text="I agree")
                if elems:
                    cx, cy, _, _ = elems[0]
                    _tap(cx, cy, "I agree")
                    time.sleep(3)
                    continue

                # Check for "More" button (precedes I agree on some pages)
                elems = self._find_ui_elements(xml, text="More")
                if not elems:
                    elems = self._find_ui_elements(xml, content_desc="More")
                if elems:
                    cx, cy, _, _ = elems[0]
                    _tap(cx, cy, "More")
                    time.sleep(2)
                    continue

                # Check for "Accept" / "ACCEPT"
                for accept_text in ["Accept", "ACCEPT"]:
                    elems = self._find_ui_elements(xml, text=accept_text)
                    if elems:
                        cx, cy, _, _ = elems[0]
                        _tap(cx, cy, accept_text)
                        time.sleep(3)
                        break
                else:
                    # Check for "Don't back up" or "Skip"
                    for skip_text in ["Don't back up", "Don’t back up", "Skip"]:
                        elems = self._find_ui_elements(xml, text=skip_text)
                        if elems:
                            cx, cy, _, _ = elems[0]
                            _tap(cx, cy, skip_text)
                            time.sleep(3)
                            break
                    else:
                        # Check if we're on the accounts page (success)
                        elems = self._find_ui_elements(xml, text=self.google_email)
                        if elems:
                            log.info("GOOGLE_REFRESH: Account appears in UI — success!")
                            break
                        # Check for "Wrong password" error
                        elems = self._find_ui_elements(xml, text="Wrong password")
                        if elems:
                            log.error("GOOGLE_REFRESH: Wrong password! Check google_password config")
                            self.mqttc.publish(
                                f"{MQTT_TOPIC_PREFIX}/google_refresh",
                                json.dumps({"status": "error", "reason": "wrong password"}))
                            _adb_cmd("input keyevent KEYCODE_HOME")
                            return
                        log.info("GOOGLE_REFRESH: Post-login screen %d — no known buttons, waiting",
                                 screen_attempt)
                        time.sleep(3)

            # Go home
            _adb_cmd("input keyevent KEYCODE_HOME")
            time.sleep(2)

            # Verify account was added
            account_check = _adb_cmd("dumpsys account | grep -c 'Account.*type=com.google'")
            log.info("GOOGLE_REFRESH: Final Google account count: %s", account_check)

            if account_check.strip() and int(account_check.strip()) > 0:
                log.info("GOOGLE_REFRESH: ====== SUCCESS — Google account refreshed ======")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/google_refresh",
                    json.dumps({"status": "success", "accounts": account_check.strip()}))
            else:
                log.error("GOOGLE_REFRESH: ====== FAILED — no Google account found after flow ======")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/google_refresh",
                    json.dumps({"status": "error", "reason": "account not found after sign-in"}))

        except Exception as e:
            log.error("GOOGLE_REFRESH: Unexpected error: %s", e, exc_info=True)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/google_refresh",
                json.dumps({"status": "error", "reason": str(e)}))
            # Try to go home in case we left settings open
            try:
                _adb_cmd("input keyevent KEYCODE_HOME")
            except Exception:
                pass
        finally:
            # Re-enable the VW app so the relay can resume token capture.
            try:
                _adb_cmd(f"pm enable {VW_PACKAGE}")
            except Exception:
                pass
            # Always resume normal operation, even on error/return.
            self._maintenance.clear()
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "off", retain=True)
            log.info("GOOGLE_REFRESH: maintenance released — normal operation resumed")

    def _await_twofa_code(self, xml, _adb_cmd, _tap, timeout=420):
        """Block until the user supplies a verification code via the web UI
        (published to vw/cmd/twofa_code), then type it into the phone's
        challenge screen. Returns the code, or None on timeout."""
        log.warning("GOOGLE_REFRESH: 2FA / verify-it's-you challenge detected — "
                    "requesting code from user")
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/google_refresh",
            json.dumps({
                "status": "2fa_required",
                "message": ("Google is asking for a 2-step verification code. "
                            "Open the relay web UI and enter the code from your "
                            "authenticator app or SMS."),
            }))
        # Critical notification (an HA automation forwards vw/notify to push).
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/notify",
            json.dumps({
                "priority": "critical",
                "title": "VW Relay: 2FA code needed",
                "message": ("Google 2-step verification is blocking the account "
                            "refresh. Enter the code in the relay web UI now."),
            }))
        self._twofa_code = None
        self._twofa_event.clear()
        log.info("GOOGLE_REFRESH: waiting up to %ds for a 2FA code from the web UI...",
                 timeout)
        got = self._twofa_event.wait(timeout=timeout)
        if not got or not self._twofa_code:
            log.error("GOOGLE_REFRESH: timed out waiting for 2FA code")
            return None
        code = self._twofa_code
        self._twofa_code = None
        # Tap a likely code input field, then type the code.
        elems = (self._find_ui_elements(xml, resource_id="idvPin")
                 or self._find_ui_elements(xml, resource_id="totpPin")
                 or self._find_ui_elements(xml, resource_id="code")
                 or self._find_ui_elements(xml, resource_id="pin"))
        if elems:
            cx, cy, _, _ = elems[0]
            _tap(cx, cy, "2FA code field")
        else:
            _tap(540, 750, "2FA code field (fallback 1080x2400)")
        time.sleep(1)
        _adb_cmd(f"input text {code}")
        time.sleep(0.5)
        _adb_cmd("input keyevent 66")  # Enter
        log.info("GOOGLE_REFRESH: 2FA code entered, submitting")
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/google_refresh",
            json.dumps({"status": "2fa_submitted"}))
        return code

    def _update_pif(self, force=False):
        """Run the Play Integrity fingerprint updater script.

        Returns True when the updater ran, False when it was skipped.

        v1.61.10: Skipped unless a PIF module is installed AND enabled on a
        Magisk/KernelSU phone.  On the APatch setup the phone attests with its
        own identity and no PIF module is used, but this used to run anyway
        whenever tokens went stale: it found a leftover (unused) PIF module,
        ran its fingerprint script, and that re-created /data/adb/pif.prop.
        With that file back, the leftover module's hooks crashed Play Store
        and the Play Integrity process on every start, so VW logins failed
        and the "fix" kept re-triggering itself.
        """
        if not force and not self._pif_update_applicable():
            log.info("PIF update skipped — no enabled PIF module to refresh "
                     "(APatch / own-identity setup). Send 'force' to "
                     "%s/cmd/update_pif to override.", MQTT_TOPIC_PREFIX)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/pif_update",
                json.dumps({"status": "skipped", "reason": "pif_not_active"}),
            )
            return False
        log.info("Running PIF fingerprint updater...")
        try:
            cmd = ["sh", "/opt/update_pif.sh", "--reboot"]
            if force:
                cmd.append("--force")
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300,
            )
            for line in result.stdout.splitlines():
                log.info(line)
            if result.stderr:
                for line in result.stderr.splitlines():
                    log.warning("PIF stderr: %s", line)
            if result.returncode == 3:
                # update_pif.sh: nothing to update on this phone
                status = "skipped"
            else:
                status = "success" if result.returncode == 0 else "failed"
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/pif_update",
                json.dumps({"status": status, "output": result.stdout[-500:]}),
            )
            # After PIF update, also unify system props to close identity mismatch.
            # The phone reboots after PIF update, so wait for it to come back first.
            if status == "success":
                try:
                    log.info("PIF UPDATE: Waiting for phone to come back after reboot...")
                    subprocess.run(["adb", "wait-for-device"], capture_output=True, timeout=120)
                    time.sleep(30)  # let boot + modules initialize
                    log.info("PIF UPDATE: Phone back — running prop_unify to close identity gap")
                    self._run_prop_unify(persist=True)
                except Exception as e:
                    log.warning("PIF UPDATE: prop_unify after PIF update failed: %s", e)
            return status != "skipped"
        except subprocess.TimeoutExpired:
            log.error("PIF update timed out")
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/pif_update",
                json.dumps({"status": "timeout"}),
            )
        except Exception as e:
            log.error("PIF update error: %s", e)
        return True

    # ── Root module state ────────────────────────────────────────────
    # Modules that update_pif.sh knows how to refresh.
    _PIF_MODULE_IDS = ("playintegrityfix", "playintegrityfork", "tricky_store")
    # Standalone Zygisk providers used on APatch/KernelSU/Magisk setups.
    _ZYGISK_MODULE_IDS = ("rezygisk", "zygisksu", "neozygisk")

    def _module_state(self, module_id):
        """Return 'enabled', 'disabled' or 'absent' for a root module.

        A module directory that carries a ``disable`` or ``remove`` marker is
        not loaded at boot, so it counts as disabled even though its files are
        still on the phone.
        """
        base = f"/data/adb/modules/{module_id}"
        try:
            r = subprocess.run(
                ["adb", "shell", "su", "-c",
                 f"ls {base}/module.prop {base}/disable {base}/remove 2>/dev/null"],
                capture_output=True, text=True, timeout=5)
        except Exception:
            return "absent"
        found = r.stdout.split()
        if f"{base}/module.prop" not in found:
            return "absent"
        if f"{base}/disable" in found or f"{base}/remove" in found:
            return "disabled"
        return "enabled"

    def _has_enabled_zygisk(self):
        """True when a standalone Zygisk provider module is installed and enabled.

        Pure APatch phones hide root in the kernel with no Zygisk/PIF, but some
        devices intentionally run APatch + ReZygisk + AlwaysStrong/PIF.
        Checking for an enabled Zygisk provider distinguishes those intentional
        stacks from leftover Magisk PIF modules on a pure APatch phone.
        """
        return any(self._module_state(m) == "enabled"
                   for m in self._ZYGISK_MODULE_IDS)

    def _pif_update_applicable(self):
        """True when the PIF fingerprint updater has something to update.

        True for Magisk/KernelSU with an enabled PIF/AlwaysStrong module, or
        APatch when a Zygisk provider (e.g. ReZygisk) and a PIF/AlwaysStrong
        module are both enabled.  On pure APatch (no Zygisk), the phone uses
        its own identity and any leftover PIF module must not be updated.
        """
        if self._detect_root_method() == "apatch" and not self._has_enabled_zygisk():
            self._warn_leftover_pif_modules()
            return False
        return any(self._module_state(m) == "enabled"
                   for m in self._PIF_MODULE_IDS)

    def _warn_leftover_pif_modules(self):
        """Warn (at most every 6 h) about PIF modules enabled under APatch.

        APatch still loads whatever is in /data/adb/modules, so a PIF module
        left over from an earlier Magisk install keeps hooking Play Store and
        the Play Integrity process.  That has crashed both on start and broken
        VW logins, so it is worth a loud line in the log.
        """
        last = getattr(self, "_leftover_pif_warned_at", None)
        if last is not None and (datetime.now() - last).total_seconds() < 6 * 3600:
            return
        self._leftover_pif_warned_at = datetime.now()
        leftover = [m for m in self._PIF_MODULE_IDS
                    if self._module_state(m) == "enabled"]
        if leftover:
            log.warning(
                "LEFTOVER MODULE: %s enabled on an APatch phone. APatch needs "
                "no PIF module, and a leftover one can crash Play Store and "
                "Play Integrity (VW login then fails). Disable it with "
                "'touch /data/adb/modules/<id>/disable' as root, then reboot "
                "the phone.", ", ".join(leftover))

    # ── Root method detection ────────────────────────────────────────
    def _detect_root_method(self):
        """Detect which root solution is active on the phone.

        Returns one of: 'apatch', 'kernelsu', 'magisk', or 'unknown'.
        APatch lives at /data/adb/ap/ and provides apd.
        KernelSU lives at /data/adb/ksu/ and provides ksud.
        Magisk lives at /data/adb/magisk/ and provides the magisk binary.
        """
        cached = getattr(self, "_root_method_cache", None)
        if cached:
            return cached
        checks = [
            ("apatch",   "test -d /data/adb/ap && echo YES"),
            ("kernelsu", "test -d /data/adb/ksu && echo YES"),
            ("magisk",   "test -d /data/adb/magisk && echo YES"),
        ]
        for method, cmd in checks:
            try:
                r = subprocess.run(
                    ["adb", "shell", "su", "-c", cmd],
                    capture_output=True, text=True, timeout=5)
                if "YES" in r.stdout:
                    log.info("ROOT_DETECT: Root method is %s", method)
                    self._root_method_cache = method
                    return method
            except Exception:
                pass
        log.info("ROOT_DETECT: Could not determine root method")
        self._root_method_cache = "unknown"
        return "unknown"

    def _is_pif_active(self):
        """Check whether a PIF/Zygisk injection framework is actually active.

        Pure APatch phones hide root at kernel level — no Zygisk, no PIF
        module, so any pif.prop on disk is a stale leftover and should be
        ignored.  Returns True when Magisk/KernelSU has an enabled PIF/TrickyStore
        module, OR when APatch intentionally runs a Zygisk provider (e.g.
        ReZygisk) alongside an enabled PIF/AlwaysStrong module.
        """
        root = self._detect_root_method()
        if root == "apatch" and not self._has_enabled_zygisk():
            log.debug("PROP_UNIFY: APatch detected without Zygisk — PIF not active (kernel-level hiding)")
            return False
        # Check if a PIF/AlwaysStrong module is installed and enabled: a module
        # with a disable/remove marker is not loaded, so its pif.prop is stale.
        for module_id in self._PIF_MODULE_IDS:
            if self._module_state(module_id) == "enabled":
                if root == "apatch":
                    log.info("PROP_UNIFY: APatch + Zygisk + %s enabled — PIF active", module_id)
                return True
        log.debug("PROP_UNIFY: No enabled PIF module — pif.prop is stale")
        return False

    # ── Prop Unify — close device identity mismatch ─────────────────
    def _check_prop_mismatch(self):
        """Compare PIF-spoofed identity vs real system props.

        Returns dict with mismatch details or None if no mismatch / no PIF config.
        PIF spoofs Build.* inside GMS only; ro.product.* stays real. If the VW
        server cross-checks PI-attested device vs the app's Build.MODEL header,
        the mismatch triggers a 401. prop_unify closes this gap.
        """
        try:
            # Skip entirely when PIF isn't active (e.g. APatch — kernel-level
            # root hiding needs no fingerprint spoofing, so any pif.prop on
            # disk is a stale leftover).
            if not self._is_pif_active():
                log.debug("PROP_UNIFY: PIF not active — skipping mismatch check")
                return None

            # Read the active PIF config (.prop or .json; AlwaysStrong/tricky_store
            # custom.pif.* takes precedence over generic /data/adb/pif.*)
            pif_values = {}
            for pif_path in [
                "/data/adb/tricky_store/custom.pif.prop",
                "/data/adb/tricky_store/custom.pif.json",
                "/data/adb/modules/tricky_store/custom.pif.prop",
                "/data/adb/modules/tricky_store/custom.pif.json",
                "/data/adb/tricky_store/pif.prop",
                "/data/adb/tricky_store/pif.json",
                "/data/adb/modules/tricky_store/pif.prop",
                "/data/adb/modules/tricky_store/pif.json",
                "/data/adb/pif.prop",
                "/data/adb/pif.json",
                "/data/adb/modules/playintegrityfix/custom.pif.prop",
                "/data/adb/modules/playintegrityfix/custom.pif.json",
                "/data/adb/modules/playintegrityfix/pif.prop",
                "/data/adb/modules/playintegrityfix/pif.json",
                "/data/adb/modules/playintegrityfork/custom.pif.prop",
                "/data/adb/modules/playintegrityfork/custom.pif.json",
                "/data/adb/modules/playintegrityfork/pif.prop",
                "/data/adb/modules/playintegrityfork/pif.json",
            ]:
                read_cmd = f"cat {pif_path} 2>/dev/null"
                r = subprocess.run(
                    ["adb", "shell", f"su -c {shlex.quote(read_cmd)}"],
                    capture_output=True, text=True, timeout=10)
                raw = r.stdout.strip() if r.returncode == 0 else ""
                if raw:
                    parsed = {}
                    if pif_path.endswith(".json") or raw.startswith("{"):
                        try:
                            data = json.loads(raw)
                            if isinstance(data, dict):
                                parsed = {str(k).strip().upper(): str(v).strip()
                                          for k, v in data.items() if v is not None}
                        except Exception:
                            pass
                    if not parsed:
                        for line in raw.splitlines():
                            line = line.strip()
                            if line.startswith("#") or "=" not in line:
                                continue
                            key, _, val = line.partition("=")
                            parsed[key.strip().upper()] = val.strip()
                    if parsed.get("FINGERPRINT"):
                        pif_values = parsed
                        log.info("PROP_UNIFY: Found PIF config at %s (MODEL=%s)",
                                 pif_path, pif_values.get("MODEL", "?"))
                        break

            if not pif_values.get("FINGERPRINT"):
                # PIF module was detected as enabled, so log what config files
                # actually exist on disk to aid diagnosis.
                try:
                    ls_cmd = ("ls -1 /data/adb/tricky_store /data/adb/modules/tricky_store "
                              "/data/adb/modules/playintegrityfix /data/adb/modules/playintegrityfork "
                              "2>/dev/null | head -n 60")
                    ls_r = subprocess.run(
                        ["adb", "shell", f"su -c {shlex.quote(ls_cmd)}"],
                        capture_output=True, text=True, timeout=5)
                    listing = " | ".join(l.strip() for l in ls_r.stdout.splitlines() if l.strip())
                    log.info("PROP_UNIFY: PIF active but no fingerprint config found in standard paths "
                             "(files: %s)", listing or "none")
                except Exception:
                    log.info("PROP_UNIFY: PIF active but no fingerprint config found in standard paths")
                return None

            # Parse PIF fingerprint to derive expected values
            fp = pif_values["FINGERPRINT"]
            # Format: brand/product/device:release/id/incremental:type/tags
            parts = fp.split("/")
            fp_brand = parts[0] if len(parts) > 0 else ""
            fp_product = parts[1] if len(parts) > 1 else ""
            rest = "/".join(parts[2:])
            fp_device = rest.split(":")[0] if ":" in rest else rest

            expected = {
                "model": pif_values.get("MODEL", fp_device),
                "device": pif_values.get("DEVICE", fp_device),
                "brand": pif_values.get("BRAND", fp_brand),
                "manufacturer": pif_values.get("MANUFACTURER", fp_brand),
                "product": pif_values.get("PRODUCT", fp_product),
                "fingerprint": fp,
            }

            # Read current system props (include APatch/KSU/Magisk bin dirs
            # for resetprop, and fall back to getprop if unavailable)
            root_path = "PATH=/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:$PATH"
            actual = {}
            prop_map = {
                "model": "ro.product.model",
                "device": "ro.product.device",
                "brand": "ro.product.brand",
                "manufacturer": "ro.product.manufacturer",
                "product": "ro.product.name",
                "fingerprint": "ro.build.fingerprint",
            }
            for key, prop in prop_map.items():
                prop_cmd = f"{root_path} resetprop {prop} 2>/dev/null || getprop {prop}"
                r = subprocess.run(
                    ["adb", "shell", f"su -c {shlex.quote(prop_cmd)}"],
                    capture_output=True, text=True, timeout=5)
                actual[key] = r.stdout.strip() if r.returncode == 0 else ""

            # Also check the FULL fingerprint family —
            # ro.build.fingerprint might be correct while
            # vendor/system/bootimage/odm/product/system_ext
            # still show the real device fingerprint
            fp_family = [
                "ro.vendor.build.fingerprint",
                "ro.system.build.fingerprint",
                "ro.bootimage.build.fingerprint",
                "ro.odm.build.fingerprint",
                "ro.product.build.fingerprint",
                "ro.system_ext.build.fingerprint",
            ]
            for fp_prop in fp_family:
                fp_cmd = f"{root_path} resetprop {fp_prop} 2>/dev/null || getprop {fp_prop}"
                r = subprocess.run(
                    ["adb", "shell", f"su -c {shlex.quote(fp_cmd)}"],
                    capture_output=True, text=True, timeout=5)
                fp_actual = (r.stdout.strip()
                             if r.returncode == 0 else "")
                if (fp_actual and fp_actual != expected["fingerprint"]
                        and actual.get("fingerprint") == expected["fingerprint"]):
                    # Main fingerprint matched but a family
                    # member doesn't — override actual to flag it
                    actual["fingerprint"] = fp_actual
                    log.warning(
                        "PROP_UNIFY: %s still has original "
                        "value '%s' (need '%s')",
                        fp_prop, fp_actual,
                        expected["fingerprint"])
                    break

            # Compare
            mismatches = {}
            for key in expected:
                if expected[key] and actual.get(key) and expected[key] != actual[key]:
                    mismatches[key] = {"expected": expected[key], "actual": actual[key]}

            if mismatches:
                log.warning("PROP_UNIFY: Device identity mismatch detected! %s",
                            json.dumps(mismatches))
                return {
                    "has_mismatch": True,
                    "mismatches": mismatches,
                    "pif_fingerprint": fp,
                    "pif_model": expected["model"],
                    "real_model": actual.get("model", ""),
                }
            else:
                log.info("PROP_UNIFY: System props already unified with PIF config")
                return {"has_mismatch": False}

        except Exception as e:
            log.error("PROP_UNIFY: Mismatch check failed: %s", e)
            return None

    def _run_prop_unify(self, persist=True):
        """Unify ro.product.* system props with the active PIF fingerprint.

        If AlwaysStrong's prop_unify.sh exists on the phone, delegates to it.
        Otherwise does the resetprop commands directly. Optionally creates a
        /data/adb/service.d/ boot script so the fix persists across reboots.

        Returns dict with status and details.
        """
        result = {"status": "unknown"}
        try:
            # Step 1: Check for mismatch first
            mismatch = self._check_prop_mismatch()
            if mismatch is None:
                result = {"status": "skipped", "reason": "no PIF config found"}
                log.info("PROP_UNIFY: Skipped — no PIF config active")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/prop_unify",
                    json.dumps(result), retain=True)
                return result
            if not mismatch.get("has_mismatch"):
                result = {"status": "already_unified", "reason": "props already match PIF config"}
                log.info("PROP_UNIFY: Already unified — nothing to do")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/prop_unify",
                    json.dumps(result), retain=True)
                return result

            log.info("PROP_UNIFY: Mismatch detected — unifying props. PIF model=%s, real model=%s",
                     mismatch.get("pif_model"), mismatch.get("real_model"))

            # Step 2: Try AlwaysStrong's prop_unify.sh first
            prop_unify_paths = [
                "/data/adb/modules/tricky_store/prop_unify.sh",
                "/data/adb/modules/playintegrityfix/prop_unify.sh",
            ]
            script_found = False
            for script_path in prop_unify_paths:
                check_cmd = f"test -f {script_path} && echo EXISTS"
                check = subprocess.run(
                    ["adb", "shell", f"su -c {shlex.quote(check_cmd)}"],
                    capture_output=True, text=True, timeout=5)
                if "EXISTS" in check.stdout:
                    script_found = True
                    log.info("PROP_UNIFY: Found prop_unify.sh at %s — executing", script_path)
                    # Run it with MODPATH set to the module directory and
                    # root tool bins in PATH (needed for resetprop on APatch)
                    mod_dir = script_path.rsplit("/", 1)[0]
                    run_cmd = (f"PATH=/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:$PATH "
                               f"MODPATH={mod_dir} sh {script_path} 2>&1")
                    r = subprocess.run(
                        ["adb", "shell", f"su -c {shlex.quote(run_cmd)}"],
                        capture_output=True, text=True, timeout=30)
                    for line in r.stdout.splitlines():
                        log.info("PROP_UNIFY [script]: %s", line)
                    if r.returncode == 0:
                        result = {
                            "status": "unified_via_script",
                            "script": script_path,
                            "output": r.stdout[-500:],
                            "mismatches_fixed": mismatch.get("mismatches", {}),
                        }
                    else:
                        log.warning("PROP_UNIFY: Script returned rc=%d, falling back to manual", r.returncode)
                        script_found = False  # fall through to manual
                    break

            # Step 3: Manual resetprop if no script or script failed
            if not script_found:
                log.info("PROP_UNIFY: No prop_unify.sh found — doing manual resetprop")
                resetprop_cmds = []
                for mm_key, mm_val in mismatch.get("mismatches", {}).items():
                    expected_val = mm_val["expected"]
                    if mm_key == "model":
                        resetprop_cmds.append(f"resetprop -n ro.product.model '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.product.system.model '{expected_val}'")
                    elif mm_key == "device":
                        resetprop_cmds.append(f"resetprop -n ro.product.device '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.build.product '{expected_val}'")
                    elif mm_key == "brand":
                        resetprop_cmds.append(f"resetprop -n ro.product.brand '{expected_val}'")
                    elif mm_key == "manufacturer":
                        resetprop_cmds.append(f"resetprop -n ro.product.manufacturer '{expected_val}'")
                    elif mm_key == "product":
                        resetprop_cmds.append(f"resetprop -n ro.product.name '{expected_val}'")
                    elif mm_key == "fingerprint":
                        # ALL 7 fingerprint family props must match
                        resetprop_cmds.append(f"resetprop -n ro.build.fingerprint '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.vendor.build.fingerprint '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.system.build.fingerprint '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.bootimage.build.fingerprint '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.odm.build.fingerprint '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.product.build.fingerprint '{expected_val}'")
                        resetprop_cmds.append(f"resetprop -n ro.system_ext.build.fingerprint '{expected_val}'")

                # Also scrub OEM-specific product props that leak real identity
                for part in ["odm", "vendor", "product", "system_ext"]:
                    for field in ["model", "brand", "manufacturer", "device", "name"]:
                        resetprop_cmds.append(f"resetprop --delete ro.product.{part}.{field} 2>/dev/null")

                if resetprop_cmds:
                    full_cmd = ("export PATH=/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:$PATH && "
                                + " && ".join(resetprop_cmds))
                    r = subprocess.run(
                        ["adb", "shell", f"su -c {shlex.quote(full_cmd)}"],
                        capture_output=True, text=True, timeout=30)
                    log.info("PROP_UNIFY [manual]: rc=%d stdout=%s",
                             r.returncode, r.stdout.strip()[:300])
                    if r.stderr:
                        log.warning("PROP_UNIFY [manual] stderr: %s", r.stderr.strip()[:300])
                    result = {
                        "status": "unified_manual",
                        "commands_run": len(resetprop_cmds),
                        "mismatches_fixed": mismatch.get("mismatches", {}),
                    }
                else:
                    result = {"status": "no_action", "reason": "no resetprop commands needed"}

            # Step 4: Verify the fix worked
            post_check = self._check_prop_mismatch()
            if post_check and not post_check.get("has_mismatch"):
                log.info("PROP_UNIFY: SUCCESS — all props now match PIF config")
                result["verified"] = True
            elif post_check and post_check.get("has_mismatch"):
                remaining = post_check.get("mismatches", {})
                # Step 4b: If script left mismatches, fix them with manual resetprop
                if script_found and remaining:
                    log.info("PROP_UNIFY: Script left %d mismatches — patching with resetprop", len(remaining))
                    patch_cmds = []
                    for mm_key, mm_val in remaining.items():
                        ev = mm_val["expected"]
                        if mm_key == "model":
                            patch_cmds += [f"resetprop -n ro.product.model '{ev}'", f"resetprop -n ro.product.system.model '{ev}'"]
                        elif mm_key == "device":
                            patch_cmds += [f"resetprop -n ro.product.device '{ev}'", f"resetprop -n ro.build.product '{ev}'"]
                        elif mm_key == "brand":
                            patch_cmds.append(f"resetprop -n ro.product.brand '{ev}'")
                        elif mm_key == "manufacturer":
                            patch_cmds.append(f"resetprop -n ro.product.manufacturer '{ev}'")
                        elif mm_key == "product":
                            patch_cmds.append(f"resetprop -n ro.product.name '{ev}'")
                        elif mm_key == "fingerprint":
                            # ALL 7 fingerprint family props
                            patch_cmds += [
                                f"resetprop -n ro.build.fingerprint '{ev}'",
                                f"resetprop -n ro.vendor.build.fingerprint '{ev}'",
                                f"resetprop -n ro.system.build.fingerprint '{ev}'",
                                f"resetprop -n ro.bootimage.build.fingerprint '{ev}'",
                                f"resetprop -n ro.odm.build.fingerprint '{ev}'",
                                f"resetprop -n ro.product.build.fingerprint '{ev}'",
                                f"resetprop -n ro.system_ext.build.fingerprint '{ev}'",
                            ]
                    if patch_cmds:
                        full_cmd = ("export PATH=/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:$PATH && "
                                    + " && ".join(patch_cmds))
                        r2 = subprocess.run(
                            ["adb", "shell", f"su -c {shlex.quote(full_cmd)}"],
                            capture_output=True, text=True, timeout=30)
                        log.info("PROP_UNIFY [patch]: rc=%d, fixed %d remaining props", r2.returncode, len(patch_cmds))
                        # Re-verify after patch
                        post_check2 = self._check_prop_mismatch()
                        if post_check2 and not post_check2.get("has_mismatch"):
                            log.info("PROP_UNIFY: SUCCESS — all props now match after patch")
                            result["verified"] = True
                            result["status"] = "unified_via_script_plus_patch"
                            result.pop("remaining_mismatches", None)
                        else:
                            remaining = post_check2.get("mismatches", {}) if post_check2 else remaining
                            log.warning("PROP_UNIFY: Still mismatched after patch: %s", remaining)
                            result["verified"] = False
                            result["remaining_mismatches"] = remaining
                else:
                    log.warning("PROP_UNIFY: Partial success — remaining mismatches: %s", remaining)
                    result["verified"] = False
                    result["remaining_mismatches"] = remaining

            # Step 5: Create boot persistence script if requested
            if persist and result.get("status", "").startswith("unified"):
                self._create_prop_unify_boot_script()

            # Step 6: Refresh ADB-seeded device headers so x-app-device-model
            # reflects the unified spoofed model (unless Frida already captured
            # live headers directly from the app).
            if result.get("status", "").startswith("unified"):
                self._populate_device_headers(overwrite_seeded=True)

            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/prop_unify",
                json.dumps(result), retain=True)
            return result

        except Exception as e:
            log.error("PROP_UNIFY: Failed: %s", e)
            result = {"status": "error", "error": str(e)}
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/prop_unify",
                json.dumps(result), retain=True)
            return result

    def _create_prop_unify_boot_script(self):
        """Create a /data/adb/service.d/ boot script that re-runs prop_unify on boot.

        This ensures resetprops persist across reboots without needing the relay
        to be running at boot time.
        """
        try:
            script_name = "50_prop_unify_relay.sh"
            script_path = f"/data/adb/service.d/{script_name}"

            # The boot script delegates to AlwaysStrong's prop_unify.sh if present,
            # otherwise it's a no-op (the relay will handle it when it starts).
            boot_script = """#!/system/bin/sh
# prop_unify_relay.sh — created by VW Token Relay
# Ensures PIF-spoofed identity is applied system-wide at boot.
# Delegates to AlwaysStrong's prop_unify.sh first, then
# explicitly sets ALL 7 fingerprint family props from PIF config.

export PATH="/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:$PATH"
sleep 15  # wait for modules to initialize

PROP_UNIFY=""
for p in /data/adb/modules/tricky_store/prop_unify.sh /data/adb/modules/playintegrityfix/prop_unify.sh; do
  [ -f "$p" ] && PROP_UNIFY="$p" && break
done

if [ -n "$PROP_UNIFY" ]; then
  MODPATH="$(dirname "$PROP_UNIFY")"
  log -t PropUnifyRelay "Running $PROP_UNIFY (MODPATH=$MODPATH)"
  MODPATH="$MODPATH" sh "$PROP_UNIFY" 2>&1 | log -t PropUnifyRelay
  log -t PropUnifyRelay "prop_unify complete (rc=$?)"
else
  log -t PropUnifyRelay "No prop_unify.sh found — relay will handle on startup"
fi

# Read PIF fingerprint and apply to ALL fingerprint family props.
# AlwaysStrong's script may only fix ro.build.fingerprint but
# VW/Audi apps check vendor/system/bootimage/odm/product/system_ext too.
PIF_FP=""
for pf in /data/adb/tricky_store/pif.prop /data/adb/modules/tricky_store/custom.pif.prop; do
  if [ -f "$pf" ]; then
    PIF_FP=$(grep -E "^FINGERPRINT=" "$pf" | head -1 | cut -d= -f2-)
    [ -n "$PIF_FP" ] && break
  fi
done

if [ -n "$PIF_FP" ]; then
  log -t PropUnifyRelay "Applying fingerprint to all 7 family props: $PIF_FP"
  resetprop -n ro.build.fingerprint "$PIF_FP"
  resetprop -n ro.vendor.build.fingerprint "$PIF_FP"
  resetprop -n ro.system.build.fingerprint "$PIF_FP"
  resetprop -n ro.bootimage.build.fingerprint "$PIF_FP"
  resetprop -n ro.odm.build.fingerprint "$PIF_FP"
  resetprop -n ro.product.build.fingerprint "$PIF_FP"
  resetprop -n ro.system_ext.build.fingerprint "$PIF_FP"
  log -t PropUnifyRelay "All 7 fingerprint family props set"
else
  log -t PropUnifyRelay "WARNING: Could not read PIF fingerprint from config"
fi
"""
            # Create service.d directory and write the boot script via base64
            # to avoid shell/heredoc quoting issues over adb shell su -c.
            b64_script = base64.b64encode(boot_script.encode("utf-8")).decode("ascii")
            install_cmd = (
                f"mkdir -p /data/adb/service.d && "
                f"echo {b64_script} | base64 -d > {script_path} && "
                f"chmod 755 {script_path} && "
                f"chown root:root {script_path}"
            )
            subprocess.run(
                ["adb", "shell", f"su -c {shlex.quote(install_cmd)}"],
                capture_output=True, text=True, timeout=10)

            # Verify
            verify_cmd = f"test -x {script_path} && echo OK"
            r = subprocess.run(
                ["adb", "shell", f"su -c {shlex.quote(verify_cmd)}"],
                capture_output=True, text=True, timeout=5)
            if "OK" in r.stdout:
                log.info("PROP_UNIFY: Boot script created at %s", script_path)
            else:
                log.warning("PROP_UNIFY: Boot script may not have been created properly")

        except Exception as e:
            log.error("PROP_UNIFY: Failed to create boot script: %s", e)
    def _store_token_from_header(self, token, url):
        """Store an access token captured from an Authorization header."""
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return
            payload = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))

            expiry = datetime.fromtimestamp(claims["exp"])
            self.user_id = claims.get("sub", self.user_id)
            vehicle_id = claims.get("tid")  # vehicle-scoped tokens have tid

            with self._lock:
                if vehicle_id and str(url).startswith("http"):
                    # A request of the app itself (not a token restored
                    # from MQTT or read from storage).  The app asks for a
                    # car's data only while it shows that car, every 10
                    # seconds, with that car's token.
                    if vehicle_id != self._on_screen_vid:
                        log.info("Car on screen: %s (was %s)", vehicle_id[:8],
                                 (self._on_screen_vid or "unknown")[:8])
                    self._on_screen_vid = vehicle_id
                if vehicle_id and datetime.now() > expiry + timedelta(
                        minutes=DEAD_TOKEN_MIN):
                    return  # a stale header being replayed
                if vehicle_id:
                    old = self.tokens.get(vehicle_id, {}).get("token", "")
                    if old != token:
                        self.tokens[vehicle_id] = {"token": token, "expiry": expiry}
                        if vehicle_id not in self.vehicle_ids:
                            self.vehicle_ids.append(vehicle_id)
                        self._last_token_time = datetime.now()
                        # v1.61.5: Reset starvation counters on fresh token
                        if self._consecutive_starvation_recoveries > 0:
                            log.info("Token captured — clearing starvation recovery state")
                            self._consecutive_starvation_recoveries = 0
                            self._starvation_notified = False
                        log.info("Vehicle token updated: %s (full tid=%s, exp %s)",
                                 vehicle_id[:8], vehicle_id, expiry.strftime("%H:%M"))
                else:
                    if self.global_token != token:
                        self.global_token = token
                        self.global_expiry = expiry
                        self._last_token_time = datetime.now()
                        # v1.61.5: Reset starvation counters on fresh token
                        if self._consecutive_starvation_recoveries > 0:
                            log.info("Token captured — clearing starvation recovery state")
                            self._consecutive_starvation_recoveries = 0
                            self._starvation_notified = False
                        log.info("Global token updated (exp %s)", expiry.strftime("%H:%M"))
        except Exception as e:
            log.debug("Token parse error: %s", e)

    def _store_tokens_from_response(self, body_str, request_body_str=None, url=None):
        """Parse and store tokens from an OIDC token response.
        VW IDP returns camelCase keys (idToken, accessToken, refreshToken)
        so we normalize to snake_case before processing."""
        # Remember the real token endpoint the app used (region-dependent:
        # ca00 for Canada, us00 for US) so _direct_idp_refresh targets the
        # same IDP that minted the refresh_token, regardless of BASE_URL.
        if url and url.endswith("/token"):
            self.idp_token_url = url
        try:
            body = json.loads(body_str)
        except json.JSONDecodeError:
            log.debug("TOKEN_RESP: not JSON: %s", body_str[:200])
            return
        # Log response keys for debugging
        log.info("TOKEN_RESP: keys=%s len=%d",
                 list(body.keys())[:10], len(body_str))
        # If error response, log the full error detail
        if "error" in body:
            log.warning("TOKEN_RESP ERROR: %s — %s",
                        body.get("error"),
                        body.get("error_description",
                                 body.get("message", "no desc")))
            log.debug("TOKEN_RESP ERROR full: %s", body_str[:500])

        # ── Normalize camelCase → snake_case (VW IDP convention) ──
        key_map = {
            "idToken": "id_token",
            "accessToken": "access_token",
            "refreshToken": "refresh_token",
            "tokenType": "token_type",
            "expiresIn": "expires_in",
        }
        for camel, snake in key_map.items():
            if camel in body and snake not in body:
                body[snake] = body.pop(camel)
                log.debug("Token key normalized: %s → %s", camel, snake)

        # ── Extract code_verifier and play_integrity_token from request body ──
        if request_body_str:
            try:
                # Request body is URL-encoded: grant_type=...&code_verifier=...&play_integrity_token=...
                from urllib.parse import parse_qs
                req_params = parse_qs(request_body_str)
                if "code_verifier" in req_params:
                    self.code_verifier = req_params["code_verifier"][0]
                    log.info("Captured code_verifier from token request (len=%d)", len(self.code_verifier))
                # The client_id differs per app flavour/region — capture the
                # real one so _direct_idp_refresh doesn't post US credentials
                # to the CA IDP (which fails invalid_client/invalid_grant).
                if "client_id" in req_params and req_params["client_id"][0] != self.idp_client_id:
                    self.idp_client_id = req_params["client_id"][0]
                    log.info("Captured OIDC client_id from token request: %s", self.idp_client_id)
                if "play_integrity_token" in req_params:
                    pi_token = req_params["play_integrity_token"][0]
                    if pi_token and pi_token != "unavailable":
                        self.play_integrity_token = pi_token
                        log.info("Play Integrity token captured! (len=%d)", len(pi_token))
                    else:
                        log.debug("play_integrity_token present but value=%r", pi_token)
            except Exception:
                pass

        with self._lock:
            if "refresh_token" in body:
                self.refresh_token = body["refresh_token"]
                rt_exp = body.get("refresh_expires_in", 2592000)
                log.info("Refresh token captured (expires in %dd)", rt_exp // 86400)
            if "id_token" in body:
                self.id_token = body["id_token"]
                log.info("id_token captured! (len=%d)", len(self.id_token))
            if "access_token" in body:
                self._store_token_from_header(body["access_token"], "token_response")

        # Publish the full token dict for CarConnectivity connector consumption
        # This is the key integration point — the connector's MQTTTokenSession
        # subscribes to this topic and uses these tokens for API calls
        token_relay = {}
        for key in ("access_token", "refresh_token", "id_token", "token_type",
                     "expires_in", "scope"):
            if key in body:
                token_relay[key] = body[key]
        # Preserve id_token from memory if response doesn't include it
        # (refresh_token grants don't return id_token, but we need it for RST)
        if "id_token" not in token_relay and self.id_token:
            token_relay["id_token"] = self.id_token
        # Include Play Integrity token — the connector needs this for US endpoint
        if self.play_integrity_token:
            token_relay["play_integrity_token"] = self.play_integrity_token
        # Persist code_verifier in retained MQTT so it survives relay/app restarts
        # (needed for _direct_idp_refresh to work after recovery)
        if self.code_verifier:
            token_relay["code_verifier"] = self.code_verifier
        # Persist region-specific IDP parameters so direct refresh keeps
        # working after a relay restart without waiting for fresh app traffic
        if self.idp_client_id:
            token_relay["idp_client_id"] = self.idp_client_id
        if self.idp_token_url:
            token_relay["idp_token_url"] = self.idp_token_url
        if token_relay.get("access_token"):
            # Add issued_at so consumers can calculate real remaining TTL
            token_relay["issued_at"] = datetime.now().isoformat()
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/token_relay",
                json.dumps(token_relay),
                retain=True,
            )
            log.info("Published full token to %s/token_relay for connector (id_token=%s)",
                     MQTT_TOPIC_PREFIX, "yes" if "id_token" in token_relay else "no")

    # ── Direct IDP token refresh (fallback for id_token capture) ──
    # Fallbacks only: the preferred values (idp_client_id / idp_token_url)
    # are captured from the app's own token requests, so the relay targets
    # whichever regional IDP the installed flavour uses — releaseca → CA
    # (ca00), release → US (us00).  Posting a refresh_token to the wrong
    # region's IDP fails with invalid_client/invalid_grant.
    VW_DEFAULT_CLIENT_ID = "69eb3c39-d2be-4006-8197-37cc4971e8fe_MYVW_ANDROID"

    def _direct_idp_refresh(self):
        """DISABLED — direct IDP refresh removed to avoid unnecessary 401s
        hitting VW's auth server.  The relay now relies exclusively on
        Frida-captured tokens from the VW app's own internal OIDC refresh
        cycle (~every 30 min).  All callers fall through to wake-app /
        Frida capture paths when this returns False.
        """
        log.debug("IDP refresh: DISABLED — relay uses Frida-captured tokens only")
        return False

    # ── Vehicle data parsing & MQTT publishing ────────────────────
    def _parse_and_publish_vehicle_data(self, url, body_str, method="GET"):
        """Parse API response and publish structured data to per-topic MQTT."""
        try:
            body = json.loads(body_str)
        except json.JSONDecodeError:
            return

        short = url.replace(BASE_URL, "")

        # Extract vehicle ID from URL
        m = re.search(r"/vehicle/([0-9a-f-]{36})", url)
        vid = m.group(1) if m else "unknown"

        data = body.get("data", body)

        # ── Garage (vehicle list) ──
        if "/account/v1/garage" in url:
            if "vehicles" in (data or {}):
                vehicles = []
                for v in data["vehicles"]:
                    vehicles.append({
                        "vin": v.get("vin"),
                        "vehicleId": v.get("vehicleId"),
                        "nickname": v.get("vehicleNickName"),
                        "model": v.get("modelName"),
                    })
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/garage",
                    json.dumps(vehicles), retain=True,
                )
                log.info("Published garage data (%d vehicles)", len(vehicles))
                # Populate vehicle_ids from garage so the swap feature
                # knows about all vehicles before tokens arrive.
                with self._lock:
                    for v in data["vehicles"]:
                        gvid = v.get("vehicleId")
                        if gvid and v.get("vin"):
                            self._vehicle_vins[gvid] = v["vin"]
                        if gvid and gvid not in self.vehicle_ids:
                            self.vehicle_ids.append(gvid)
                            log.info("GARAGE: Discovered vehicle %s (%s)",
                                     gvid[:8], v.get("vehicleNickName", ""))
            return

        # ── RVS vehicle status ──
        if "/rvs/v1/vehicle/" in url and data:
            with self._lock:
                self.vehicle_data.setdefault(vid, {})["rvs"] = data

            # Power status → range, fuel
            ps = data.get("powerStatus")
            if ps:
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/{vid}/power",
                    json.dumps({
                        "cruise_range": ps.get("cruiseRange"),
                        "range_units": ps.get("cruiseRangeUnits", "KM"),
                        "fuel_percent": ps.get("fuelPercentRemaining"),
                    }), retain=True,
                )

            # Odometer
            if "currentMileage" in data:
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/{vid}/odometer",
                    json.dumps({"km": data["currentMileage"]}), retain=True,
                )

            # Location
            loc = data.get("location") or data.get("lastParkedLocation")
            if loc and loc.get("latitude") and loc.get("longitude"):
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/{vid}/location",
                    json.dumps({
                        "latitude": loc["latitude"],
                        "longitude": loc["longitude"],
                        "timestamp": loc.get("timestamp"),
                    }), retain=True,
                )

            # Exterior status → doors, windows, lights, lock
            ext = data.get("exteriorStatus")
            if ext:
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/{vid}/doors",
                    json.dumps({
                        "door_status": ext.get("doorStatus"),
                        "door_lock_status": ext.get("doorLockStatus"),
                        "secure": ext.get("secure"),
                    }), retain=True,
                )
                if ext.get("windowStatus"):
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/{vid}/windows",
                        json.dumps(ext["windowStatus"]), retain=True,
                    )
                if ext.get("lightStatus"):
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/{vid}/lights",
                        json.dumps(ext["lightStatus"]), retain=True,
                    )

            # Also publish full raw RVS for anything we missed
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/{vid}/rvs_raw",
                json.dumps(data),
            )
            log.debug("Published RVS data for %s", vid[:8])
            return

        # ── EV climate ──
        if "/ev/v1/vehicle/" in url and "/climate/" in url and data:
            with self._lock:
                self.vehicle_data.setdefault(vid, {})["climate"] = data

            climate_out = {}
            csr = data.get("climateStatusReport")
            if csr:
                climate_out["state"] = csr.get("climateStatusInd")
                climate_out["remaining_min"] = csr.get("remainingclimatizationTimeMin")
            cs = data.get("climateSettings")
            if cs:
                tt = cs.get("targetTemperature", {})
                climate_out["target_temp"] = tt.get("temperature")
                climate_out["temp_unit"] = tt.get("unit")
                climate_out["seat_heating"] = {
                    k: v for k, v in cs.items() if "seat" in k.lower() or "Seat" in k
                }

            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/{vid}/climate",
                json.dumps(climate_out), retain=True,
            )
            log.info("Published climate data for %s", vid[:8])
            return

        # ── EV charging ──
        if ("/ev/v1/vehicle/" in url and "/charg" in url) or "/charging/" in url:
            if data:
                with self._lock:
                    self.vehicle_data.setdefault(vid, {})["charging"] = data
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/{vid}/charging",
                    json.dumps(data), retain=True,
                )
                log.info("Published charging data for %s", vid[:8])
            return

        # ── Lock/unlock response ──
        if "/lockunlock/" in url:
            action = "lock" if method == "PUT" else "lock_status"
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/{vid}/lock_response",
                json.dumps(data),
            )
            return

        # ── RRS privileges/capabilities ──
        if "/rrs/v1/privileges/" in url and data:
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/{vid}/capabilities",
                json.dumps(data), retain=True,
            )
            return

        # ── Catch-all: publish raw to api_response ──
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/api_response",
            json.dumps({"url": short, "method": method, "body": body_str[:4000]}),
        )

    # ── Frida callbacks ─────────────────────────────────────────────
    def _on_message(self, message, data):
        if message["type"] != "send":
            if message["type"] == "error":
                log.error("Frida error: %s", message.get("description", ""))
            return

        payload = message["payload"]
        msg_type = payload.get("type")

        if msg_type == "status":
            log.info("Frida: %s", payload["msg"])

        elif msg_type == "token_response":
            log.info("TOKEN_RESP from URL: %s %s",
                     payload.get("method", "?"), payload.get("url", "?"))
            self._store_tokens_from_response(payload["body"], payload.get("requestBody"),
                                             payload.get("url"))
            self._publish_tokens()
            self._expect_gc_crash = True  # tokens captured; suppress reattach on ART GC crash
            # v1.59.4: only clear the login-failure counter on a GENUINE grant
            # (access/id token present).  A 401 error response — e.g. PI dropped to
            # BASIC so VW returns "Unauthorized exception" at /oidc/v1/token — is a
            # token_response too, and clearing on it masked repeated login failures,
            # so the counter never reached the escalation threshold and the relay
            # never auto-fixed (or notified about) a real PI loss.
            _granted = False
            try:
                _tr_body = json.loads(payload.get("body") or "{}")
                _granted = bool(_tr_body.get("access_token") or _tr_body.get("id_token"))
            except Exception:
                _granted = False
            if _granted and self._consecutive_login_failures:
                log.info("LOGIN: fresh OIDC grant captured — clearing login-failure "
                         "counter (was %d)", self._consecutive_login_failures)
                self._consecutive_login_failures = 0
                # v1.61.0: Clear auto-pause if login recovered
                if self._auto_paused:
                    log.info("AUTO_PAUSE: Login recovered — clearing auto-pause")
                    self._maintenance.clear()
                    self._auto_paused = False
                    self._auto_pause_notified = False
                    self._playstore_recovery_attempted = False
                    self._playstore_signin_attempted = False
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "off", retain=True)
                    self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/auto_paused", "off", retain=True)
            elif not _granted:
                log.debug("TOKEN_RESP carried no grant (error/empty) — NOT clearing "
                          "login-failure counter (=%d)", self._consecutive_login_failures)

        elif msg_type == "auth_header":
            self._store_token_from_header(payload["token"], payload["url"])
            self._expect_gc_crash = True  # tokens captured; suppress reattach on ART GC crash
            m = re.search(r"/vehicle/([0-9a-f-]{36})", payload["url"])
            if m:
                vid = m.group(1)
                with self._lock:
                    if vid not in self.vehicle_ids:
                        self.vehicle_ids.append(vid)
            # Publish to token_relay on token CHANGE only (dedup)
            with self._lock:
                token = self.global_token
                refresh = self.refresh_token
                id_tok = self.id_token
            if token and token != getattr(self, '_last_relayed_token', None):
                self._last_relayed_token = token
                relay_data = {"access_token": token, "token_type": "bearer"}
                # Compute expires_in from JWT exp claim so CC connector
                # knows the token is still valid (not stale expires_in
                # from original OAuth grant)
                try:
                    jwt_parts = token.split(".")
                    jwt_b64 = jwt_parts[1] + "=" * (-len(jwt_parts[1]) % 4)
                    jwt_claims = json.loads(base64.urlsafe_b64decode(jwt_b64))
                    exp = jwt_claims.get("exp")
                    if exp:
                        relay_data["expires_in"] = int(exp - time.time())
                except Exception as e:
                    log.warning("JWT decode failed for expires_in: %s", e)
                # Fallback: use global_expiry already computed by
                # _store_token_from_header (always available after a
                # successful auth_header capture)
                if "expires_in" not in relay_data:
                    with self._lock:
                        ge = getattr(self, 'global_expiry', None)
                    if ge:
                        relay_data["expires_in"] = int(
                            (ge - datetime.now()).total_seconds())
                        log.info("expires_in from global_expiry fallback: %d",
                                 relay_data["expires_in"])
                if refresh:
                    relay_data["refresh_token"] = refresh
                if id_tok:
                    relay_data["id_token"] = id_tok
                if self.play_integrity_token:
                    relay_data["play_integrity_token"] = self.play_integrity_token
                if self.idp_client_id:
                    relay_data["idp_client_id"] = self.idp_client_id
                if self.idp_token_url:
                    relay_data["idp_token_url"] = self.idp_token_url
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/token_relay",
                    json.dumps(relay_data),
                    retain=True,
                )
                self._publish_tokens()
                log.info("Published token_relay (new token, expires_in=%s)", relay_data.get("expires_in", "MISSING"))

        elif msg_type == "id_token_url":
            # Capture ALL OAuth tokens from URL query params (redirect callback)
            url = payload.get("url", "")
            if "idToken=" in url:
                try:
                    from urllib.parse import urlparse, parse_qs
                    parsed = urlparse(url)
                    qp = parse_qs(parsed.query)
                    # Log all query param keys for diagnostics
                    param_keys = sorted(qp.keys())
                    log.info("URL_TOKEN_PARAMS: keys=%s host=%s path=%s",
                             param_keys, parsed.hostname or "?", parsed.path[:60])
                    if "idToken" in qp:
                        captured_id = qp["idToken"][0]
                        if captured_id.startswith("eyJ") and len(captured_id) > 100:
                            with self._lock:
                                self.id_token = captured_id
                            log.info("id_token captured from URL query param! (len=%d)", len(captured_id))
                            self._expect_gc_crash = True  # token captured; suppress reattach on ART GC crash
                    # Extract accessToken if present in the same redirect URL
                    if "accessToken" in qp:
                        at = qp["accessToken"][0]
                        if at.startswith("eyJ") and len(at) > 100:
                            log.info("ACCESS_TOKEN captured from URL query param! (len=%d)", len(at))
                            with self._lock:
                                self.access_token = at
                                try:
                                    import base64 as _b64, json as _json
                                    payload_b64 = at.split(".")[1]
                                    payload_b64 += "=" * (4 - len(payload_b64) % 4)
                                    claims = _json.loads(_b64.urlsafe_b64decode(payload_b64))
                                    exp_ts = claims.get("exp")
                                    if exp_ts:
                                        self.global_expiry = datetime.fromtimestamp(exp_ts)
                                        log.info("Global token updated from URL accessToken (exp %s)",
                                                 self.global_expiry.strftime("%H:%M"))
                                except Exception as e:
                                    log.debug("Failed to decode accessToken claims: %s", e)
                            self._publish_tokens()
                    # Extract refreshToken if present
                    if "refreshToken" in qp:
                        rt = qp["refreshToken"][0]
                        if len(rt) > 20:
                            log.info("REFRESH_TOKEN captured from URL query param! (len=%d)", len(rt))
                            with self._lock:
                                self.refresh_token = rt
                    # Also check alternative param names (camelCase vs snake_case)
                    for alt_at in ("access_token",):
                        if alt_at in qp:
                            at = qp[alt_at][0]
                            if at.startswith("eyJ") and len(at) > 100:
                                log.info("ACCESS_TOKEN captured from URL param '%s'! (len=%d)", alt_at, len(at))
                                with self._lock:
                                    self.access_token = at
                                    try:
                                        import base64 as _b64, json as _json
                                        payload_b64 = at.split(".")[1]
                                        payload_b64 += "=" * (4 - len(payload_b64) % 4)
                                        claims = _json.loads(_b64.urlsafe_b64decode(payload_b64))
                                        exp_ts = claims.get("exp")
                                        if exp_ts:
                                            self.global_expiry = datetime.fromtimestamp(exp_ts)
                                            log.info("Global token updated from URL access_token (exp %s)",
                                                     self.global_expiry.strftime("%H:%M"))
                                    except Exception as e:
                                        log.debug("Failed to decode access_token claims: %s", e)
                                self._publish_tokens()
                    for alt_rt in ("refresh_token",):
                        if alt_rt in qp:
                            rt = qp[alt_rt][0]
                            if len(rt) > 20:
                                log.info("REFRESH_TOKEN captured from URL param '%s'! (len=%d)", alt_rt, len(rt))
                                with self._lock:
                                    self.refresh_token = rt
                except Exception as e:
                    log.debug("Failed to extract tokens from URL: %s", e)

        elif msg_type == "hook_debug":
            # Enhanced diagnostics from agent v3.2+
            debug_msg = payload.get("msg", "unknown")
            if debug_msg == "oidc_request":
                hdrs = payload.get("headers", "")
                log.info("FRIDA_OIDC: %s request to %s", payload.get("method", "?"), payload.get("url", "?"))
                if hdrs:
                    # Collapse \r\n to | for single-line logging
                    flat = hdrs.replace("\r\n", " | ").replace("\n", " | ")
                    log.info("FRIDA_OIDC_HEADERS: %s", flat[:2000])
            elif debug_msg == "oidc_response_complete":
                log.info("FRIDA_OIDC: response complete url=%s status=%s bodyLen=%s gzip=%s",
                         payload.get("url", "?"), payload.get("status", "?"),
                         payload.get("bodyLen", "?"), payload.get("isGzip", "?"))
            elif debug_msg == "gzip_fail":
                log.warning("FRIDA_GZIP: decompression failed for %s: %s",
                            payload.get("url", "?"), payload.get("error", "?"))
            else:
                log.debug("FRIDA_DEBUG: %s %s", debug_msg, str(payload)[:200])

        elif msg_type == "hook_error":
            log.warning("Frida hook error: %s", payload.get("error", "unknown"))

        elif msg_type == "diag_stats":
            # Periodic diagnostics from agent v3.2+ — log for visibility
            delta = payload.get("delta", {})
            alpn = payload.get("alpn", {})
            cumul = payload.get("cumulative", {})
            log.info(
                "FRIDA_DIAG: SSL_write=%d parsed=%d h2=%d | SSL_read=%d readErr=%d | "
                "ALPN ssl=%d ctx=%d | tokens=%d api=%d completed=%d | conns=%d",
                delta.get("sslWriteCalls", 0), delta.get("sslWriteParsed", 0),
                delta.get("h2Detected", 0), delta.get("sslReadCalls", 0),
                delta.get("sslReadError", 0),
                delta.get("alpnPerSslH2Stripped", 0), delta.get("alpnCtxH2Stripped", 0),
                cumul.get("tokenResp", 0), cumul.get("apiResp", 0),
                cumul.get("responsesCompleted", 0),
                cumul.get("trackedConns", 0),
            )
            if delta.get("h2Detected", 0) > 0:
                log.warning("FRIDA_DIAG: HTTP/2 binary frames detected — "
                            "ALPN forcing may not cover all connections")

        elif msg_type == "app_headers":
            # Dynamic header capture — mirrors whatever headers the VW
            # app actually sends so the relay stays in sync after app
            # updates and works on any phone model.
            new_hdrs = payload.get("headers", {})
            if new_hdrs:
                with self._lock:
                    old = dict(self._app_headers)
                    self._app_headers.update(new_hdrs)
                    self._frida_header_keys.update(new_hdrs.keys())
                # Log changes (first capture or delta)
                if not old:
                    log.info("APP_HEADERS: Captured from VW app: %s",
                             json.dumps(new_hdrs, indent=None))
                    # Publish to MQTT for visibility in HA
                    if self.mqttc:
                        self.mqttc.publish(
                            f"{MQTT_TOPIC_PREFIX}/app_headers",
                            json.dumps(new_hdrs), retain=True)
                else:
                    changed = {k: v for k, v in new_hdrs.items()
                               if old.get(k) != v}
                    if changed:
                        log.info("APP_HEADERS: Updated: %s",
                                 json.dumps(changed, indent=None))
                        if self.mqttc:
                            with self._lock:
                                all_hdrs = dict(self._app_headers)
                            self.mqttc.publish(
                                f"{MQTT_TOPIC_PREFIX}/app_headers",
                                json.dumps(all_hdrs), retain=True)

        elif msg_type == "full_traffic":
            # Legacy handler — full_traffic capture removed in v1.13.0
            # to fix native crashes. Just log the URL for debugging.
            log.debug("TRAFFIC: %s %s", payload.get("method", "?"), payload.get("url", "?"))

        elif msg_type == "api_response":
            url = payload.get("url", "")
            body_str = payload.get("body", "")
            method = payload.get("method", "GET")
            # Log /ss/ request bodies captured by Frida (SpinService debugging)
            if "/ss/v1/" in url and payload.get("requestBody"):
                log.info("FRIDA_SS: %s %s", method, url)
                log.info("FRIDA_SS: REQUEST BODY: %s", payload["requestBody"][:2000])
                req_hdrs = payload.get("requestHeaders", {})
                if req_hdrs:
                    log.info("FRIDA_SS: REQUEST HEADERS: %s",
                             json.dumps(req_hdrs)[:1000])
                log.info("FRIDA_SS: RESPONSE: %s", body_str[:1000])
            self._parse_and_publish_vehicle_data(url, body_str, method)
            # Cache pairing data from pair/v1 responses
            if "/pair/v1/vehicle/" in url and "pairingRequest" in url and body_str:
                try:
                    resp_data = json.loads(body_str).get("data", {})
                    if resp_data.get("pairingKeySeed") and resp_data.get("pairingId"):
                        vid_match = re.search(r'/vehicle/([a-f0-9-]+)/', url)
                        if vid_match:
                            vid = vid_match.group(1)
                            self._cached_pairings[vid] = resp_data
                            log.info("PAIR_CACHE: Cached pairing for %s: id=%s",
                                     vid[:8], resp_data["pairingId"][:8])
                except Exception:
                    pass

    # ── Frida connection ────────────────────────────────────────────
    def _ensure_frida_server(self):
        """Make sure frida-server is running on the phone. Restart via ADB if not."""
        try:
            check = subprocess.run(
                ["adb", "shell", "su", "-c", "pidof frida-server"],
                capture_output=True, text=True, timeout=10,
            )
            if check.returncode == 0 and check.stdout.strip():
                pids = check.stdout.strip().split()
                if len(pids) > 1:
                    log.warning("FRIDA_SERVER: %d zombie instances detected "
                                "(pids %s) — killing all and restarting",
                                len(pids), check.stdout.strip())
                    subprocess.run(
                        ["adb", "shell", "su", "-c", "killall frida-server"],
                        capture_output=True, timeout=10,
                    )
                    time.sleep(1)
                    # Fall through to restart below
                else:
                    log.debug("FRIDA_SERVER: already running (pid %s)", check.stdout.strip())
                    return True
        except Exception as e:
            log.warning("FRIDA_SERVER: pidof check failed: %s", e)

        log.info("FRIDA_SERVER: Not running — restarting via ADB...")
        # Kill any stale process first
        subprocess.run(
            ["adb", "shell", "su", "-c", "killall frida-server"],
            capture_output=True, timeout=10,
        )
        time.sleep(1)
        # Start fresh
        try:
            subprocess.run(
                ["adb", "shell", "su", "-c",
                 "/data/local/tmp/frida-server -D &"],
                capture_output=True, timeout=10,
            )
            time.sleep(3)  # Give it a moment to bind
            # Verify it started
            verify = subprocess.run(
                ["adb", "shell", "su", "-c", "pidof frida-server"],
                capture_output=True, text=True, timeout=10,
            )
            if verify.returncode == 0 and verify.stdout.strip():
                log.info("FRIDA_SERVER: Restarted successfully (pid %s)",
                         verify.stdout.strip())
                return True
            else:
                log.error("FRIDA_SERVER: Failed to start")
                return False
        except Exception as e:
            log.error("FRIDA_SERVER: Restart error: %s", e)
            return False

    def _attach_frida_safe(self, timeout=90):
        """Run _attach_frida in a daemon thread with a timeout guard.

        Frida USB operations (spawn, attach, load, resume) have no built-in
        timeout and can hang indefinitely if the USB transport is in a bad
        state — especially after a process crash or when another thread is
        also using the USB device.  Running the attach sequence in a
        timeout-guarded thread prevents the caller (keepalive) from blocking
        forever.

        v1.53.13: Added to prevent the process-freeze deadlock.
        """
        result = [False]
        exc_info = [None]

        def _worker():
            try:
                result[0] = self._attach_frida()
            except Exception as e:
                exc_info[0] = e
                result[0] = False

        t = threading.Thread(target=_worker, daemon=True,
                             name="frida-attach-safe")
        t.start()
        t.join(timeout=timeout)
        if t.is_alive():
            log.error("FRIDA ATTACH: Timed out after %ds — aborting "
                      "(stuck thread will be abandoned as daemon)", timeout)
            # Invalidate refs — the stuck daemon thread may still hold
            # the old session/script objects but we treat them as dead.
            self.session = None
            self.script = None
            return False
        if exc_info[0]:
            log.error("FRIDA ATTACH: Error: %s", exc_info[0])
        return result[0]

    def _attach_frida_running(self):
        """Attach Frida to the ALREADY-RUNNING VW app without killing it.

        Unlike _attach_frida() which uses spawn gating (kill → spawn suspended
        → attach → resume), this method attaches to the live process.  Used
        after auto-login OIDC completes so the in-memory session survives.

        Returns True on success, False if the app isn't running or attach fails.
        """
        log.info("FRIDA_RUNNING: Attempting to attach to running VW app...")
        try:
            self.device = frida.get_usb_device(timeout=10)
        except Exception as e:
            log.error("FRIDA_RUNNING: No USB device: %s", e)
            return False

        # Find the running VW app PID
        target_pid = None
        try:
            for app in self.device.enumerate_applications():
                if app.identifier == VW_PACKAGE and app.pid:
                    target_pid = app.pid
                    break
        except Exception as e:
            log.error("FRIDA_RUNNING: Cannot enumerate apps: %s", e)
            return False

        if not target_pid:
            log.warning("FRIDA_RUNNING: VW app not running — cannot attach")
            return False

        log.info("FRIDA_RUNNING: Found running VW app PID %d", target_pid)

        # Detach existing session if any
        try:
            if self.session:
                self.session.detach()
                self.session = None
        except Exception:
            pass
        try:
            if self.script:
                self.script = None
        except Exception:
            pass

        # Attach to the running process
        try:
            self.session = self.device.attach(target_pid)
        except Exception as e:
            log.error("FRIDA_RUNNING: Cannot attach to PID %d: %s", target_pid, e)
            return False

        self.session.on("detached", self._on_detached)

        # Load the Frida script
        import os as _os
        if _os.path.isfile(COMPILED_AGENT_PATH):
            with open(COMPILED_AGENT_PATH, "r") as _f:
                script_source = _f.read()
            log.info("FRIDA_RUNNING: Using compiled agent (%d bytes)", len(script_source))
        else:
            script_source = FRIDA_SCRIPT
            log.warning("FRIDA_RUNNING: Compiled agent not found — using inline script")

        try:
            self.script = self.session.create_script(script_source, runtime="v8")
            self.script.on("message", self._on_message)
            self.script.load()
            log.info("FRIDA_RUNNING: Script loaded on running process PID %d", target_pid)
        except Exception as e:
            log.error("FRIDA_RUNNING: Script load failed: %s", e)
            return False

        # Give hooks time to initialize on running process
        import time as _time
        _time.sleep(5)
        log.info("FRIDA_RUNNING: Hooks installed on running process — app NOT killed")

        # Seed device headers from ADB (before Frida captures live ones)
        if not self._app_headers:
            threading.Thread(
                target=self._populate_device_headers, daemon=True
            ).start()

        return True

    def _attach_frida(self):
        """Attach to the VW app via USB using spawn gating.

        Spawn gating loads the Frida script while the process is still
        suspended, giving the Java bridge a chance to initialize alongside
        ART rather than attaching to an already-running process where ART
        memory layout detection can fail (Android 16+).
        """
        self._expect_gc_crash = False  # reset for fresh attach cycle
        log.info("Looking for USB device...")
        self.device = frida.get_usb_device(timeout=10)
        log.info("Device: %s", self.device.name)

        # ── Kill any existing VW app instance ──
        # Spawn gating requires a fresh process so Frida can attach
        # before ART fully initializes.
        try:
            for app in self.device.enumerate_applications():
                if app.identifier == VW_PACKAGE and app.pid:
                    log.info("Killing existing VW app (PID %d) for spawn gating...", app.pid)
                    self.device.kill(app.pid)
                    time.sleep(2)
                    break
        except Exception:
            pass

        # Also try force-stop via ADB to be thorough
        try:
            subprocess.run(
                ["adb", "shell", "am", "force-stop", VW_PACKAGE],
                capture_output=True, timeout=5,
            )
            time.sleep(1)
        except Exception:
            pass

        # ── Spawn gating: spawn suspended → attach → load → resume ──
        log.info("Spawning VW app (suspended)...")
        try:
            pid = self.device.spawn([VW_PACKAGE])
        except Exception as e:
            log.error("Cannot spawn VW app: %s", e)
            return False

        log.info("Attaching to suspended PID %d...", pid)
        try:
            self.session = self.device.attach(pid)
        except Exception as e:
            log.error("Cannot attach to PID %d: %s", pid, e)
            try:
                self.device.resume(pid)
            except Exception:
                pass
            return False

        self.session.on("detached", self._on_detached)

        log.info("Loading Frida script (process still suspended)...")
        # Load compiled agent (bundles frida-java-bridge for Frida 17+)
        # Fall back to inline script if compiled agent not found.
        import os as _os
        if _os.path.isfile(COMPILED_AGENT_PATH):
            with open(COMPILED_AGENT_PATH, "r") as _f:
                script_source = _f.read()
            log.info("Using compiled agent (%d bytes, bundled frida-java-bridge)",
                     len(script_source))
        else:
            script_source = FRIDA_SCRIPT
            log.warning("Compiled agent not found at %s — using inline script",
                        COMPILED_AGENT_PATH)

        self.script = self.session.create_script(script_source, runtime="v8")
        self.script.on("message", self._on_message)
        self.script.load()
        log.info("Script loaded")

        log.info("Resuming PID %d — ART will initialize now...", pid)
        self.device.resume(pid)

        # Give the app time to initialize after resume.
        time.sleep(5)
        log.info("Process resumed — hooks should be installing...")

        # ── Seed device headers from ADB (before Frida captures live ones) ──
        if not self._app_headers:
            threading.Thread(
                target=self._populate_device_headers, daemon=True
            ).start()

        return True

    def _rpc(self, name, *args, timeout=15):
        """Call a Frida agent RPC without waiting forever.

        exports_sync has no timeout of its own. If the app's process stops
        running (still alive, so no detach fires), the call blocks until
        Android kills the app, and the keepalive thread blocks with it.
        Raises TimeoutError; the abandoned daemon thread ends when the app
        process does.
        """
        script = self.script
        result = {}

        def _call():
            try:
                result["value"] = getattr(script.exports_sync, name)(*args)
            except Exception as e:
                result["error"] = e

        t = threading.Thread(target=_call, daemon=True, name=f"rpc-{name}")
        t.start()
        t.join(timeout)
        if t.is_alive():
            log.warning("FRIDA_RPC: %s gave no answer in %ss — app process "
                        "is not responding", name, timeout)
            raise TimeoutError(f"Frida RPC {name} timed out")
        if "error" in result:
            raise result["error"]
        return result["value"]

    def _rehook_frida(self):
        """Call the agent's rehook() RPC and return diagnostic data.

        For the compiled native agent (v3.2+), hooks are permanent — rehook()
        is a status check that returns SSL activity counters.  The returned
        diag dict lets the keepalive distinguish 'hooks alive but no OIDC
        traffic' from 'hooks dead / process gone'.
        """
        if self.script is None:
            return False
        try:
            raw = self._rpc("rehook")
            import json as _json
            result = _json.loads(raw)
            status = result.get('status', 'unknown')
            diag = result.get('diag', {})

            if status == 'hooks_reinstalled':
                log.info("REHOOK: Hooks reinstalled for token capture")
            elif status == 'already_hooked':
                log.debug("REHOOK: Hooks were still active")
            elif status == 'native_hooks_permanent':
                # Expected for compiled agent v3.2+ — log SSL activity
                ssl_writes = diag.get('sslWriteCalls', 0)
                ssl_parsed = diag.get('sslWriteParsed', 0)
                h2_frames = diag.get('h2Detected', 0)
                uptime = result.get('uptimeSeconds', 0)
                stats = result.get('stats', {})
                log.info(
                    "REHOOK: native hooks permanent | uptime=%ds | "
                    "SSL: writes=%d parsed=%d h2=%d | "
                    "tokens=%d api=%d auth=%d",
                    uptime, ssl_writes, ssl_parsed, h2_frames,
                    stats.get('tokenResp', 0), stats.get('apiResp', 0),
                    stats.get('auth', 0),
                )
                # Compute delta since last check for silent-detach logic
                if self._prev_frida_diag is not None:
                    prev_writes = self._prev_frida_diag.get('sslWriteCalls', 0)
                    delta_writes = ssl_writes - prev_writes
                    if delta_writes > 0:
                        log.debug("REHOOK: %d new SSL_write calls since last check — hooks alive",
                                  delta_writes)
                self._prev_frida_diag = diag
            else:
                log.warning("REHOOK: Unexpected status: %s", status)

            return True
        except Exception as e:
            log.warning("REHOOK: Failed: %s", e)
            return False

    def _frida_hooks_have_ssl_activity(self):
        """Check if Frida hooks are showing SSL activity since last check.

        Returns True if SSL_write/SSL_read calls have increased (or if
        establishing baseline after recovery — optimistic).
        Returns False if Frida script is gone.
        Returns None if script exists but getStats() fails (silent detach).
        """
        if self.script is None:
            return False
        try:
            raw = self._rpc("getStats")
            import json as _json
            result = _json.loads(raw)
            diag = result.get('diag', {})

            if self._prev_frida_diag is None:
                # First check after recovery — establish baseline.
                # Return True (optimistic) so keepalive uses threshold=30
                # instead of 8, avoiding premature force-restarts.
                self._prev_frida_diag = diag
                log.debug("SSL_ACTIVITY: baseline established (writes=%d)",
                          diag.get('sslWriteCalls', 0))
                return True

            prev_writes = self._prev_frida_diag.get('sslWriteCalls', 0)
            curr_writes = diag.get('sslWriteCalls', 0)
            self._prev_frida_diag = diag
            return curr_writes > prev_writes
        except Exception:
            return None

    def _on_detached(self, reason, crash):
        """Handle Frida session detach.

        v1.53.13: Removed the reattach loop that ran in Frida's callback
        thread.  That loop competed with the keepalive thread for USB/Frida
        resources, causing C-level deadlocks that froze the entire process.

        Now _on_detached just marks the session as dead and signals the
        keepalive thread (via _recovery_event) to handle recovery.  This
        ensures a single thread owns all Frida USB operations at any time.
        """
        if self._app_restart_running:
            log.info("Frida detached: reason=%s (the VW app is being "
                     "restarted on purpose)", reason)
        else:
            log.warning("Frida detached: reason=%s crash=%s", reason, crash)
        if not self._running:
            return

        self.session = None
        self.script = None

        # ── Keepalive is already recovering ──
        if self._keepalive_recovering:
            log.info("Detach during keepalive recovery — keepalive thread "
                     "is handling it")
            return

        # ── Expected ART GC crash (Android 16) ──
        if self._expect_gc_crash and reason == "process-terminated":
            log.info("Expected ART GC crash — tokens already captured. "
                     "Keepalive will recover when needed.")
            self._expect_gc_crash = False
            return

        # ── Unexpected detach — wake keepalive immediately ──
        log.info("Unexpected Frida detach — signaling keepalive for "
                 "immediate recovery")
        self._recovery_event.set()

    # ── Auto re-login ──────────────────────────────────────────────
    def _auto_relogin(self):
        """Run the auto-login script when the app needs re-authentication."""
        if not all([self.vw_email, self.vw_password, self.vw_spin]):
            log.warning("Auto-login credentials not configured — manual login required")
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/alert",
                json.dumps({"alert": "login_required", "msg": "VW app needs re-login. Credentials not configured for auto-login."}),
                retain=True,
            )
            return False

        log.info("Running auto re-login...")
        self._last_login_screen_seen = datetime.now()  # v1.59.0: app needs login (logged out)
        try:
            result = subprocess.run(
                [sys.executable, "vw_auto_login.py",
                 "--email", self.vw_email,
                 "--password", self.vw_password,
                 "--spin", self.vw_spin],
                capture_output=True, text=True, timeout=120,
                cwd=os.path.dirname(os.path.abspath(__file__)),
            )
            log.info("Auto-login output: %s", result.stdout[-200:] if result.stdout else "(empty)")
            if result.returncode == 0:
                log.info("Auto re-login completed")
                return True
            else:
                log.error("Auto re-login failed: %s", result.stderr[-200:] if result.stderr else "(empty)")
                self._consecutive_login_failures += 1  # v1.59.0: repeated failures => possible PI loss
                log.warning("AUTO-LOGIN: re-login failed — consecutive login failures=%d",
                            self._consecutive_login_failures)
                self._check_auto_pause()  # v1.61.0
                return False
        except Exception as e:
            log.error("Auto re-login error: %s", e)
            self._consecutive_login_failures += 1  # v1.59.0: repeated failures => possible PI loss
            self._check_auto_pause()  # v1.61.0
            return False

    def _car_on_screen(self):
        """The car whose vehicle token should be valid right now, or None.

        That is the car the app is showing, known from the token it sends
        with its requests (see _store_token_from_header).  Until the first
        such request after a start it is taken to be the car with the
        newest token.

        The newest token alone is not a safe guide: when the app comes
        back to a car that still holds a valid token it keeps using that
        older token, which then runs out first while the car is on screen
        (2026-12-26: the Atlas came back on screen at 12:27 with a token
        until 12:47 while the Buzz held one until 12:54; the app stopped
        asking for data at 12:46 and nothing renewed the token for 3
        minutes).  The same happens when reopening the app brings up the
        other car (12:50 that day).
        """
        with self._lock:
            if self._on_screen_vid in self.tokens:
                return self._on_screen_vid
            return max(self.tokens, key=lambda v: self.tokens[v]["expiry"],
                       default=None)

    def _drop_dead_tokens(self):
        """Forget vehicle tokens that stopped renewing long ago.

        If it is the token of the car on screen, _tokens_are_fresh() stays
        False and the app is force-restarted on every keepalive cycle.  Only
        done while the global token is current, so a real outage is still
        recovered.  In the rotation between two cars no token gets this old.
        """
        now = datetime.now()
        with self._lock:
            if (not self.global_expiry
                    or now > self.global_expiry + timedelta(minutes=10)):
                return
            dead = [vid for vid, t in self.tokens.items()
                    if now > t["expiry"] + timedelta(minutes=DEAD_TOKEN_MIN)]
            for vid in dead:
                del self.tokens[vid]
        for vid in dead:
            log.warning("Vehicle token %s expired over %d min ago and has not "
                        "renewed — no longer waiting for it. Check the phone "
                        "for a prompt blocking the vehicle dashboard",
                        vid[:8], DEAD_TOKEN_MIN)

    def _expected_token_expiries(self):
        """Expiry times of the tokens that should be valid right now.

        The VW app renews a vehicle token only for the car it is showing.
        With more than one car the relay rotates between them
        (_periodic_vehicle_swap), and the token of a car that is not on
        screen runs out before that car's next turn.  That is the rotation
        working, not a fault, and nothing the app is asked to do renews
        that token before then.

        So of the vehicle tokens only that of the car on screen counts,
        together with the global token.  Judging the tokens of the other
        cars as well made "fresh" impossible with two cars, and the
        keepalive force-restarted a healthy app twice in every rotation.
        """
        with self._lock:
            expiries = []
            car = self._car_on_screen()
            if car is not None:
                expiries.append(self.tokens[car]["expiry"])
            if self.global_expiry:
                expiries.append(self.global_expiry)
        return expiries

    def _refresh_due(self):
        """True when a token that should be valid has run out, or will
        within 10 minutes."""
        soon = datetime.now() + timedelta(minutes=10)
        return any(e < soon for e in self._expected_token_expiries())

    def _expected_token_expired(self):
        """True when a token that should be valid has run out."""
        now = datetime.now()
        return any(e <= now for e in self._expected_token_expiries())

    def _expected_token_overdue(self):
        """True when a token that should be valid ran out more than
        RENEWAL_GRACE_MIN minutes ago.

        Tokens are renewed at expiry, not before: the vehicle swap brings
        the next vehicle token and reopening the app renews the global
        token.  Both run at the start of a keepalive cycle, so a token
        that ran out a moment ago, possibly while this very cycle was
        waiting on a wake, has not had its renewal yet.  Only once that
        had its turn and brought nothing is a force-restart called for.
        """
        RENEWAL_GRACE_MIN = 5  # one keepalive cycle plus a reopen
        limit = datetime.now() - timedelta(minutes=RENEWAL_GRACE_MIN)
        return any(e <= limit for e in self._expected_token_expiries())

    def _tokens_are_fresh(self):
        """Return True if every token that should be valid now (see
        _expected_token_expiries) is valid for more than 10 minutes.

        Every such token has to pass, not just one, so the keepalive
        escalates when the global token has expired even if a vehicle
        token is still valid.

        The 10-min threshold matches _refresh_due, so a wake that brings
        no token moves on at once rather than wasting cycles on more
        wakes (the VW app never makes OIDC calls through BoringSSL, so
        waking alone never produces new tokens).
        """
        expiries = self._expected_token_expiries()
        if not expiries:
            return False  # no tokens at all
        soon = datetime.now() + timedelta(minutes=10)
        return all(e > soon for e in expiries)

    def _next_swap_car(self):
        """The car the vehicle swap goes to next: the one after the car the
        app is showing.  None with fewer than two cars.

        Counting turns alone goes wrong when the app ends up on another
        car in between (a command, or a reopen that lands on another car):
        the swap would "move" to the car already on screen, and the other
        car would wait a second turn.
        """
        with self._lock:
            cars = list(self._swap_vehicle_list or self.vehicle_ids)
        if len(cars) < 2:
            return None
        on_screen = self._car_on_screen()
        if on_screen in cars:
            at = cars.index(on_screen)
        else:
            at = self._swap_vehicle_index % len(cars)
        return cars[(at + 1) % len(cars)]

    def _vehicle_swap_due(self):
        """When the periodic vehicle swap is due, or None when there is
        none (off, or fewer than two cars).

        That is _vehicle_swap_interval minutes after the last swap (right
        away for a relay that has not swapped yet), but not before the
        token of the next car has run out.  A car that still holds a valid
        token keeps it when it comes on screen: the swap brings no new
        token, and the old one runs out on screen instead.  On 2026-12-26
        that happened twice (the Atlas at 12:27, its token ran out at
        12:47; the Buzz at 14:46, at 14:48), and both times the next
        reopen of the app ended on the other car.

        With the cars taking turns undisturbed this never waits: the next
        car's token ran out 20 minutes before its turn.  It does after
        something else put a car on screen (a remote start, a restart).
        Both cars then hold a valid token for as long as the swap waits.
        """
        if not self._vehicle_swap_enabled:
            return None
        car = self._next_swap_car()
        if car is None:
            return None
        if self._last_vehicle_swap is None:
            due = datetime.min
        else:
            due = self._last_vehicle_swap + timedelta(
                minutes=self._vehicle_swap_interval)
        with self._lock:
            held = self.tokens.get(car, {}).get("expiry")
        if held is not None and held > datetime.now():
            due = max(due, held + timedelta(seconds=2))
        return due

    def _log_swap_waiting_for_token(self, now):
        """Say once that the swap is past its interval and waits for the
        next car's token to run out."""
        if (self._last_vehicle_swap is not None
                and now < self._last_vehicle_swap + timedelta(
                    minutes=self._vehicle_swap_interval)):
            return  # simply not time yet
        car = self._next_swap_car()
        with self._lock:
            held = self.tokens.get(car, {}).get("expiry")
        if held is None or self._swap_postponed_for == (car, held):
            return
        self._swap_postponed_for = (car, held)
        log.info("VEHICLE_SWAP: %s still holds a token until %s — its turn "
                 "starts when that has run out",
                 car[:8], held.strftime("%H:%M:%S"))

    def _seconds_to_vehicle_swap(self):
        """Seconds until the periodic vehicle swap is due (negative once it
        is), or None when there is no swap to wait for: none at all, or
        one that goes with the next cycle whenever that is (a relay that
        has not swapped yet)."""
        due = self._vehicle_swap_due()
        if due is None or due == datetime.min:
            return None
        return (due - datetime.now()).total_seconds()

    def _late_for_cycle(self):
        """What came due while the last cycle was busy and now waits for
        the start of a cycle: a token that ran out and has not had its
        reopen, and the vehicle swap.  Empty when there is nothing."""
        late = []
        now = datetime.now()
        expired = [e for e in self._expected_token_expiries() if e <= now]
        if expired and max(expired) != self._reopened_for:
            late.append(("token", max(expired)))
        swap_in = self._seconds_to_vehicle_swap()
        if swap_in is not None and swap_in <= 0:
            late.append(("swap", self._last_vehicle_swap))
        return tuple(late)

    def _next_keepalive_wait(self):
        """Seconds until the next keepalive cycle: the usual 3 minutes, but
        timed so that a cycle lands just after the next token expiry, just
        after the vehicle swap becomes due and on a planned restart of the
        app, and none starts in the minute before any of them.

        A cycle that starts shortly before an expiry is still busy when
        the token runs out (a wake takes most of a minute), and the swap
        or the reopen that renews the token then has to wait for the
        cycle after that one.  The swap is done at the start of a cycle,
        so a cycle has to start when it is due for it to be on time.

        The swap comes every 25 minutes and the global token runs out
        every 30, so now and then the two fall within a minute of each
        other and the second comes due while the cycle for the first is
        still busy.  It then gets a cycle of its own right away, once: if
        that cycle cannot deal with it (maintenance, a login in progress,
        a remote start), the usual rhythm applies again.
        """
        late = self._late_for_cycle()
        if late and late != self._hurried_for:
            self._hurried_for = late
            return 2
        # (seconds until it is due, seconds until the cycle for it)
        now = datetime.now()
        ahead = [((e - now).total_seconds(), (e - now).total_seconds() + 5)
                 for e in self._expected_token_expiries() if e > now]
        swap_in = self._seconds_to_vehicle_swap()
        if swap_in is not None and swap_in > 0:
            ahead.append((swap_in, swap_in + 1))
        restart_in = self._seconds_to_planned_restart()
        if restart_in is not None:
            ahead.append((restart_in, restart_in + 1))
        if ahead and min(ahead)[0] <= 180 + 60:
            return min(ahead)[1]
        return 180

    def _reopen_app_if_expired(self):
        """Close and reopen the app when a token has just expired.

        The app renews its token when it is reopened, but not while it sits
        on the dashboard.  This keeps the process (and Frida) alive, unlike
        the force-restart that follows if it doesn't work.  Tried once per
        expiry.  Returns True if fresh tokens arrived.
        """
        now = datetime.now()
        expired = [e for e in self._expected_token_expiries() if e <= now]
        if not expired or max(expired) == self._reopened_for:
            return False
        if self._handle_pending_login():
            return False
        self._reopened_for = max(expired)
        log.info("Token expired — reopening the VW app to renew it")
        if VW_PACKAGE in (self._get_foreground_activity() or ""):
            subprocess.run(
                ["adb", "shell", "su", "-c", "input keyevent BACK"],
                capture_output=True, timeout=10)
            time.sleep(3)
        subprocess.run(
            ["adb", "shell", "am", "start",
             "-a", "android.intent.action.MAIN",
             "-c", "android.intent.category.LAUNCHER",
             VW_PACKAGE],
            capture_output=True, timeout=10)
        time.sleep(10)
        self._navigate_to_vehicle()
        time.sleep(20)
        return self._tokens_are_fresh()

    # ── v1.61.0: Auto-pause & Play Store recovery ───────────────────
    def _check_playstore_health(self):
        """Check if Play Store is signed in (needed for PI attestation).

        Returns 'ok', 'signed_out', or 'unknown'.
        """
        try:
            # Check for Google accounts on device — if none, Play Store
            # isn't signed in, which means GMS can't do PI attestation.
            r = subprocess.run(
                ["adb", "shell", "dumpsys", "account"],
                capture_output=True, text=True, timeout=15,
            )
            output = r.stdout or ""
            # Look for "Account {" lines containing a google.com account
            if "Account {" in output and "type=com.google" in output:
                return "ok"
            elif "Account {" in output:
                # Accounts exist but no Google account
                log.warning("PLAYSTORE: No Google account found on device")
                return "signed_out"
            else:
                # No accounts at all, or parse failure
                log.warning("PLAYSTORE: Cannot determine account status")
                return "unknown"
        except Exception as e:
            log.warning("PLAYSTORE: Health check failed: %s", e)
            return "unknown"

    def _fix_playstore_crash(self):
        """Fix 'Play Store keeps stopping' by clearing Play Store data.

        Returns True if the fix was applied.
        """
        try:
            # Check if Play Store is crash-looping by looking for the crash
            # notification or the error dialog in the UI
            r = subprocess.run(
                ["adb", "shell", "dumpsys", "activity", "processes"],
                capture_output=True, text=True, timeout=15,
            )
            output = r.stdout or ""
            # Check for crash state — "has crashed" or "stopped" state
            vending_crashed = False
            if "com.android.vending" in output:
                # Also try UI check for the crash dialog
                xml = self._dump_ui_xml()
                if xml:
                    crash_texts = ["keeps stopping", "Play Store keeps stopping",
                                   "keeps crashing", "has stopped"]
                    for ct in crash_texts:
                        if self._find_ui_elements(xml, text=ct):
                            vending_crashed = True
                            break

            if not vending_crashed:
                # Also check notification bar for crash notification
                r2 = subprocess.run(
                    ["adb", "shell", "dumpsys", "notification"],
                    capture_output=True, text=True, timeout=15,
                )
                notif_out = r2.stdout or ""
                if "keeps stopping" in notif_out and "vending" in notif_out:
                    vending_crashed = True

            if vending_crashed:
                log.warning("PLAYSTORE_CRASH: 'Play Store keeps stopping' detected — clearing data")
                subprocess.run(
                    ["adb", "shell", "pm", "clear", "com.android.vending"],
                    capture_output=True, text=True, timeout=15,
                )
                time.sleep(3)
                # Dismiss any remaining dialog
                subprocess.run(
                    ["adb", "shell", "input", "keyevent", "KEYCODE_HOME"],
                    capture_output=True, text=True, timeout=5,
                )
                log.info("PLAYSTORE_CRASH: Play Store data cleared, rebooting phone")
                subprocess.run(
                    ["adb", "shell", "setprop", "sys.powerctl", "reboot"],
                    capture_output=True, text=True, timeout=10,
                )
                return True
            return False
        except Exception as e:
            log.warning("PLAYSTORE_CRASH: Check failed: %s", e)
            return False

    def _attempt_playstore_signin(self):
        """Try to sign into Play Store using stored Google credentials.

        When Play Store shows a sign-in notification or the Google account
        is missing, this opens Play Store, navigates the sign-in flow,
        and enters the stored google_email/google_password.

        Returns True if sign-in was attempted, False if skipped.
        """
        if self._playstore_signin_attempted:
            log.info("PLAYSTORE_SIGNIN: Already attempted this cycle — skipping")
            return False

        if not self.google_email or not self.google_password:
            log.warning("PLAYSTORE_SIGNIN: No google_email/google_password configured — skipping")
            return False

        self._playstore_signin_attempted = True
        log.info("PLAYSTORE_SIGNIN: ====== Starting Play Store auto sign-in ======")

        # Pause the relay loop to prevent interference
        was_paused = self._maintenance.is_set()
        self._maintenance.set()

        def _adb(cmd_str, timeout=10):
            try:
                r = subprocess.run(
                    ["adb", "shell"] + cmd_str.split(),
                    capture_output=True, text=True, timeout=timeout)
                return r.stdout.strip()
            except Exception as e:
                log.warning("PLAYSTORE_SIGNIN: adb failed: %s", e)
                return ""

        def _adb_su(cmd_str, timeout=10):
            try:
                r = subprocess.run(
                    ["adb", "shell", "su", "-c", cmd_str],
                    capture_output=True, text=True, timeout=timeout)
                return r.stdout.strip()
            except Exception as e:
                log.warning("PLAYSTORE_SIGNIN: adb su failed: %s", e)
                return ""

        def _tap(x, y, desc=""):
            log.info("PLAYSTORE_SIGNIN: tap(%d, %d) %s", x, y, desc)
            _adb(f"input tap {x} {y}")
            time.sleep(1.5)

        try:
            # First, check if Play Store is crash-looping
            if self._fix_playstore_crash():
                log.info("PLAYSTORE_SIGNIN: Play Store was crashing — fixed, "
                         "will retry sign-in next cycle")
                return True  # recovery attempted but need reboot first

            # Wake screen
            self._wake_screen()
            time.sleep(1)

            # Stop VW app from stealing focus
            _adb_su(f"pm disable {VW_PACKAGE}")
            _adb_su(f"am force-stop {VW_PACKAGE}")
            _adb("input keyevent KEYCODE_HOME")
            time.sleep(1)

            # ── Step 1: Check if Google account exists ──
            account_check = _adb_su(
                "dumpsys account | grep -c 'Account.*type=com.google'")
            has_google = account_check.strip() not in ("0", "")
            log.info("PLAYSTORE_SIGNIN: Google account present: %s (count=%s)",
                     has_google, account_check.strip())

            if has_google:
                # Account exists — just open Play Store to trigger re-auth
                log.info("PLAYSTORE_SIGNIN: Account exists — opening Play Store "
                         "to trigger re-authentication")
                _adb("am start -a android.intent.action.MAIN "
                     "-n com.android.vending/com.google.android.finsky.activities.MainActivity")
                time.sleep(5)

                # Check if Play Store opened OK or is showing a sign-in prompt
                xml = self._dump_ui_xml()
                if xml:
                    # Check for sign-in prompts
                    signin_texts = ["Sign in", "sign in", "Complete setup",
                                    "Finish setting up", "Add your account",
                                    "Use your Google Account"]
                    found_signin = False
                    for st in signin_texts:
                        if self._find_ui_elements(xml, text=st):
                            found_signin = True
                            log.info("PLAYSTORE_SIGNIN: Sign-in prompt found: '%s'", st)
                            break

                    if not found_signin:
                        # Play Store opened normally — account is fine
                        log.info("PLAYSTORE_SIGNIN: Play Store opened normally — "
                                 "no sign-in needed")
                        _adb("input keyevent KEYCODE_HOME")
                        return False

                    # Found sign-in prompt — tap through it
                    sign_in_btns = self._find_ui_elements(xml, text="Sign in")
                    if sign_in_btns:
                        cx, cy, _, _ = sign_in_btns[0]
                        _tap(cx, cy, "Sign in button")
                        time.sleep(5)
                    else:
                        # Try tapping "Add your account" or similar
                        for btn_text in ["Add your account", "Complete setup",
                                         "Finish setting up"]:
                            btns = self._find_ui_elements(xml, text=btn_text)
                            if btns:
                                cx, cy, _, _ = btns[0]
                                _tap(cx, cy, f"{btn_text} button")
                                time.sleep(5)
                                break

                # After tapping sign-in, we may land on the Google sign-in page
                # or the account picker (if the account still exists in GMS)
                xml = self._dump_ui_xml()
                if xml:
                    # Check if we're on account picker (email already shown)
                    acct_elems = self._find_ui_elements(xml, text=self.google_email)
                    if acct_elems:
                        cx, cy, _, _ = acct_elems[0]
                        _tap(cx, cy, f"Select account {self.google_email}")
                        time.sleep(5)
                        log.info("PLAYSTORE_SIGNIN: Selected existing account from picker")
                        # Handle I agree / Terms of Service screens
                        self._handle_google_post_login_screens(_adb, _tap)
                        log.info("PLAYSTORE_SIGNIN: ====== Completed (account picker) ======")
                        return True
            else:
                # No Google account — need full sign-in via Settings
                log.info("PLAYSTORE_SIGNIN: No Google account — going through "
                         "Settings → Add Account")
                _adb("am start -a android.settings.ADD_ACCOUNT_SETTINGS")
                time.sleep(3)

                # Tap "Google" in account type list
                xml = self._dump_ui_xml()
                if xml:
                    elems = self._find_ui_elements(xml, text="Google")
                    if elems:
                        cx, cy, _, _ = elems[0]
                        _tap(cx, cy, "Google account type")
                    else:
                        _tap(280, 485, "Google account type (fallback)")
                time.sleep(5)

            # ── Step 2: Google sign-in flow (email → password) ──
            # Wait for email field
            email_entered = False
            for attempt in range(6):
                xml = self._dump_ui_xml()
                if not xml:
                    time.sleep(3)
                    continue

                # Look for email field by resource-id
                elems = self._find_ui_elements(xml, resource_id="identifierId")
                if elems:
                    cx, cy, _, _ = elems[0]
                    _tap(cx, cy, "email field")
                    time.sleep(0.5)
                    escaped_email = self.google_email.replace("@", "\\@")
                    _adb_su(f"input text {escaped_email}")
                    time.sleep(0.3)
                    _adb("input keyevent 66")  # Enter
                    log.info("PLAYSTORE_SIGNIN: Email entered")
                    email_entered = True
                    break

                # Check for "Email or phone" label
                ep_elems = self._find_ui_elements(xml, text="Email or phone")
                if ep_elems:
                    # Tap the field area (below the label)
                    cx, cy, _, _ = ep_elems[0]
                    _tap(cx, cy + 50, "email field (near label)")
                    time.sleep(0.5)
                    escaped_email = self.google_email.replace("@", "\\@")
                    _adb_su(f"input text {escaped_email}")
                    time.sleep(0.3)
                    _adb("input keyevent 66")
                    log.info("PLAYSTORE_SIGNIN: Email entered (via label)")
                    email_entered = True
                    break

                log.info("PLAYSTORE_SIGNIN: Waiting for email field (attempt %d)...", attempt)
                time.sleep(3)

            if not email_entered:
                log.warning("PLAYSTORE_SIGNIN: Could not find email field — aborting")
                _adb("input keyevent KEYCODE_HOME")
                return True  # still counts as attempted

            time.sleep(8)  # wait for password page

            # ── Step 3: Password entry ──
            pw_entered = False
            for attempt in range(6):
                xml = self._dump_ui_xml()
                if not xml:
                    time.sleep(3)
                    continue

                elems = self._find_ui_elements(xml, resource_id="password")
                if not elems:
                    elems = self._find_ui_elements(xml, resource_id="passwordInput")
                if elems:
                    cx, cy, _, _ = elems[0]
                    _tap(cx, cy, "password field")
                    time.sleep(0.5)
                    _adb_su(f"input text {self.google_password}")
                    time.sleep(0.3)
                    _adb("input keyevent 66")
                    log.info("PLAYSTORE_SIGNIN: Password entered")
                    pw_entered = True
                    break

                pw_label = self._find_ui_elements(xml, text="Enter your password")
                if pw_label:
                    cx, cy, _, _ = pw_label[0]
                    _tap(cx, cy + 50, "password field (near label)")
                    time.sleep(0.5)
                    _adb_su(f"input text {self.google_password}")
                    time.sleep(0.3)
                    _adb("input keyevent 66")
                    log.info("PLAYSTORE_SIGNIN: Password entered (via label)")
                    pw_entered = True
                    break

                log.info("PLAYSTORE_SIGNIN: Waiting for password field (attempt %d)...", attempt)
                time.sleep(3)

            if not pw_entered:
                log.warning("PLAYSTORE_SIGNIN: Could not find password field — aborting")
                _adb("input keyevent KEYCODE_HOME")
                return True

            time.sleep(10)  # wait for Google to process

            # ── Step 4: Handle post-login screens ──
            self._handle_google_post_login_screens(_adb, _tap)

            # ── Step 5: Verify ──
            time.sleep(3)
            account_check = _adb_su(
                "dumpsys account | grep -c 'Account.*type=com.google'")
            log.info("PLAYSTORE_SIGNIN: Google account count after sign-in: %s",
                     account_check.strip())

            if account_check.strip() not in ("0", ""):
                log.info("PLAYSTORE_SIGNIN: ====== SUCCESS — Google account restored ======")
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/playstore_health", "ok", retain=True)
                # Clear GMS data to force fresh attestation with new account
                subprocess.run(
                    ["adb", "shell", "pm", "clear", "com.google.android.gms"],
                    capture_output=True, text=True, timeout=15,
                )
                log.info("PLAYSTORE_SIGNIN: Cleared GMS data for fresh PI attestation")
                time.sleep(2)
                # Reboot for clean state
                subprocess.run(
                    ["adb", "shell", "setprop", "sys.powerctl", "reboot"],
                    capture_output=True, text=True, timeout=10,
                )
                log.info("PLAYSTORE_SIGNIN: Reboot sent for fresh PI attestation")
            else:
                log.warning("PLAYSTORE_SIGNIN: Account may not have been added")

            return True

        except Exception as e:
            log.error("PLAYSTORE_SIGNIN: Failed: %s", e)
            return True  # still counts as attempted
        finally:
            # Re-enable VW app
            try:
                _adb_su(f"pm enable {VW_PACKAGE}")
            except Exception:
                pass
            # Restore maintenance state if we weren't paused before
            if not was_paused:
                self._maintenance.clear()
            # Go home
            try:
                _adb("input keyevent KEYCODE_HOME")
            except Exception:
                pass

    def _handle_google_post_login_screens(self, _adb, _tap):
        """Handle Google's post-login screens (I agree, Don't back up, etc.)."""
        for screen_attempt in range(8):
            xml = self._dump_ui_xml()
            if not xml:
                time.sleep(3)
                continue

            # Check for "I agree"
            elems = self._find_ui_elements(xml, text="I agree")
            if elems:
                cx, cy, _, _ = elems[0]
                _tap(cx, cy, "I agree")
                time.sleep(3)
                continue

            # Check for "More" (precedes I agree)
            elems = self._find_ui_elements(xml, text="More")
            if elems:
                cx, cy, _, _ = elems[0]
                _tap(cx, cy, "More")
                time.sleep(2)
                continue

            # Check for "Accept" / "ACCEPT"
            for accept_text in ["Accept", "ACCEPT"]:
                elems = self._find_ui_elements(xml, text=accept_text)
                if elems:
                    cx, cy, _, _ = elems[0]
                    _tap(cx, cy, accept_text)
                    time.sleep(3)
                    break
            else:
                # Check for "Don't back up" or "Skip"
                for skip_text in ["Don't back up", "Don\u2019t back up", "Skip"]:
                    elems = self._find_ui_elements(xml, text=skip_text)
                    if elems:
                        cx, cy, _, _ = elems[0]
                        _tap(cx, cy, skip_text)
                        time.sleep(3)
                        break
                else:
                    # Check for wrong password
                    if self._find_ui_elements(xml, text="Wrong password"):
                        log.error("PLAYSTORE_SIGNIN: Wrong password! "
                                  "Check google_password config")
                        break
                    # Check for 2FA (we can't handle this automatically)
                    twofa_texts = ["2-Step Verification", "Verify it's you",
                                   "Enter code", "verification code"]
                    if any(self._find_ui_elements(xml, text=t) for t in twofa_texts):
                        log.warning("PLAYSTORE_SIGNIN: 2FA required — "
                                    "requesting code via MQTT")
                        code = self._await_twofa_code(xml, _adb, _tap)
                        if code is None:
                            log.error("PLAYSTORE_SIGNIN: 2FA timeout — aborting")
                            break
                        time.sleep(6)
                        continue
                    # No more screens to handle — probably done
                    log.info("PLAYSTORE_SIGNIN: No more post-login screens")
                    break

    def _attempt_playstore_recovery(self):
        """Try to recover from Play Store sign-out.

        Recovery ladder:
        1. Try Play Store auto sign-in (enters Google creds via ADB UI)
        2. If sign-in fails/already tried → clear GMS data + reboot

        Returns True if recovery was attempted (not necessarily successful).
        """
        if self._playstore_recovery_attempted:
            log.info("PLAYSTORE: Recovery already attempted this cycle — skipping")
            return False

        # Step 1: Try auto sign-in first (less destructive)
        if not self._playstore_signin_attempted:
            log.info("PLAYSTORE: Trying auto sign-in before GMS reset")
            if self._attempt_playstore_signin():
                # Sign-in was attempted — give it a chance before escalating
                return True

        # Step 2: Escalate to GMS clear + reboot
        self._playstore_recovery_attempted = True
        log.warning("PLAYSTORE: Sign-in didn't work — clearing GMS data + reboot")

        try:
            # Clear GMS data
            subprocess.run(
                ["adb", "shell", "pm", "clear", "com.google.android.gms"],
                capture_output=True, text=True, timeout=15,
            )
            time.sleep(2)

            # Reboot the phone
            subprocess.run(
                ["adb", "shell", "setprop", "sys.powerctl", "reboot"],
                capture_output=True, text=True, timeout=10,
            )
            log.info("PLAYSTORE: Recovery reboot sent — phone will restart")
            return True
        except Exception as e:
            log.error("PLAYSTORE: Recovery failed: %s", e)
            return False

    def _check_auto_pause(self):
        """Check if auto-pause should trigger due to consecutive login failures.

        Called after _consecutive_login_failures is incremented.
        Flow: failures hit threshold → check Play Store → attempt recovery →
        if recovery fails or already attempted → auto-pause + notify.
        """
        if self._maintenance.is_set():
            return  # already paused (manual or auto)

        if self._consecutive_login_failures < self._auto_pause_threshold:
            return  # not enough failures yet

        log.warning("AUTO_PAUSE: %d consecutive login failures (threshold=%d) "
                    "— checking Play Store health",
                    self._consecutive_login_failures, self._auto_pause_threshold)

        # Step 1: Check Play Store health
        ps_health = self._check_playstore_health()
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/playstore_health",
            ps_health, retain=True,
        )

        # Step 2: If Play Store looks signed out, try recovery FIRST
        if ps_health in ("signed_out", "unknown"):
            if self._attempt_playstore_recovery():
                # Recovery attempted — wait for reboot, then give the phone
                # time to come back and GMS to re-auth.  Reset failure counter
                # so we get a fresh window of attempts after reboot.
                log.info("AUTO_PAUSE: Play Store recovery initiated — resetting "
                         "failure counter, waiting for phone reboot")
                self._consecutive_login_failures = 0
                return  # don't auto-pause yet, give recovery a chance

        # Step 3: Recovery already tried or Play Store is fine but login
        # still fails — auto-pause to stop hammering VW's auth server
        self._maintenance.set()
        self._auto_paused = True
        self._last_auto_pause_time = datetime.now()
        log.error("AUTO_PAUSE: Engaged after %d login failures — relay paused. "
                  "Play Store status: %s",
                  self._consecutive_login_failures, ps_health)

        # Publish MQTT status
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "on", retain=True)
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/auto_paused",
            json.dumps({
                "paused": True,
                "reason": "consecutive_login_failures",
                "failures": self._consecutive_login_failures,
                "playstore": ps_health,
                "since": datetime.now().isoformat(),
            }),
            retain=True,
        )

        # Step 4: Notify user via push notification
        if not self._auto_pause_notified:
            self._auto_pause_notified = True
            msg = (f"VW Token Relay auto-paused after {self._consecutive_login_failures} "
                   f"consecutive login failures. Play Store: {ps_health}. "
                   f"Check phone — may need to sign into Play Store. "
                   f"Send 'resume' via MQTT or web UI to restart.")
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/notify",
                json.dumps({
                    "priority": "critical",
                    "title": "VW Relay: Auto-Paused",
                    "message": msg,
                }),
            )
            log.info("AUTO_PAUSE: Push notification sent to user")

        self._publish_pipeline_health()

    def _global_token_valid(self):
        """True if the global token, which every login renews, is unexpired."""
        with self._lock:
            return bool(self.global_expiry
                        and self.global_expiry > datetime.now())

    def _handle_pending_login(self):
        """Give a login screen time to finish, then fill it in.

        Returns True while the caller must not restart the app.  Every restart
        throws away the login page, so without this the recoveries for stale
        tokens keep a logged-out app from ever reaching auto-login.
        """
        if not self._login_flow_active or self._maintenance.is_set():
            return False
        # Only the global token proves a login.  A vehicle token from before the
        # logout can stay valid for up to 30 min.
        if self._global_token_valid():
            self._login_flow_active = None  # login succeeded
            return False

        login_age = (datetime.now() - self._login_flow_active).total_seconds()
        if login_age < 150:  # v1.59.0: 2.5 min (was 5)
            log.info("Login flow active (%.0fs ago) — suppressing "
                     "force-restart to let login complete", login_age)
            time.sleep(30)
            return True

        # v1.53.15: Login flow stale — the WebView didn't complete on its
        # own.  Fill in email/password instead of force-restarting.
        log.warning("Login flow stale (%.0fs ago) — triggering auto-login "
                    "to fill credentials", login_age)
        self._login_flow_active = None
        try:
            self._auto_login()
        except Exception as e:
            log.error("Auto-login from stale login flow failed: %s", e)
        time.sleep(15)
        # The vehicle token may only renew later, once the S-PIN is entered
        if self._global_token_valid():
            log.info("Token flow recovered after auto-login from stale login")
            self._recovery_attempts_since_success = 0
            self._consecutive_api_failures = 0
            self._consecutive_login_failures = 0
            # v1.61.0: Clear auto-pause on login recovery
            if self._auto_paused:
                log.info("AUTO_PAUSE: Login recovered via stale-login handler — clearing auto-pause")
                self._maintenance.clear()
                self._auto_paused = False
                self._auto_pause_notified = False
                self._playstore_recovery_attempted = False
                self._playstore_signin_attempted = False
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "off", retain=True)
                self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/auto_paused", "off", retain=True)
        else:
            # Repeated failures here are the signal that PI may be lost
            # (the OIDC token exchange needs a valid PI token).
            self._consecutive_login_failures += 1
            log.warning("AUTO-LOGIN: no fresh tokens after re-login "
                        "— consecutive login failures=%d",
                        self._consecutive_login_failures)
            self._check_auto_pause()  # v1.61.0
        return True

    def _token_pipeline_active(self):
        """Return True if a new token was captured recently.

        A new token arriving shows that the app and the Frida hooks are
        alive.  For PIPELINE_GRACE_MIN minutes after one, the keepalive
        gives a token that is close to expiry, or has just expired, time
        to be renewed instead of force-restarting the app.

        New tokens arrive only about every 30 minutes (a vehicle token at
        each rotation, the global token when it expires), so this is False
        most of the time.  That alone is not a fault: _tokens_are_fresh()
        and _expected_token_expired() say whether a token is missing.
        """
        PIPELINE_GRACE_MIN = 12  # slightly > the ~7-min refresh gap
        with self._lock:
            if not self._last_token_time:
                return False
            age = (datetime.now() - self._last_token_time).total_seconds() / 60
            return age < PIPELINE_GRACE_MIN

    # ── Pipeline health (for HA auto-recovery automation) ──────────
    def _publish_pipeline_health(self):
        """Publish comprehensive health status to vw/pipeline_health (retained).

        HA auto-recovery automations consume this to decide whether to
        restart CarConnectivity or trigger force_recovery via MQTT.
        """
        now = datetime.now()

        frida_ok = self.session is not None and self.script is not None
        frida_status = "attached" if frida_ok else "detached"

        token_age_min = None
        if self._last_token_time:
            token_age_min = round(
                (now - self._last_token_time).total_seconds() / 60, 1
            )

        tokens_fresh = self._tokens_are_fresh()
        pipeline_active = self._token_pipeline_active()
        # Holding every token that should be valid is healthy, also in the
        # last minutes before one runs out: new tokens only arrive about
        # every 30 minutes, so their age says nothing while these are valid.
        tokens_valid = (bool(self._expected_token_expiries())
                        and not self._expected_token_expired())

        # v1.58.0: Consumer-starvation signal — how long every token we hold
        # has been expired.  This is independent of SSL/traffic activity, so
        # pipeline_active (auth-header echoes) cannot paint over it.
        with self._lock:
            _ph_exp = [t["expiry"] for t in self.tokens.values()]
            if self.global_expiry:
                _ph_exp.append(self.global_expiry)
            _ph_newest = max(_ph_exp) if _ph_exp else None
        starved_min = None
        if _ph_newest is not None and now > _ph_newest:
            starved_min = round((now - _ph_newest).total_seconds() / 60, 1)

        api_age_min = None
        if self._last_successful_api_call:
            api_age_min = round(
                (now - self._last_successful_api_call).total_seconds() / 60, 1
            )

        # Determine overall status
        # v1.53.11: pipeline_active means auth_headers are flowing even if
        # not all tokens pass the 10-min freshness gate (staggered refresh).
        # Treat pipeline_active + frida attached as "healthy" to avoid
        # spurious HA recovery automations.
        if starved_min is not None and starved_min > 15:
            # v1.58.0: Every captured token expired beyond the staggered-
            # refresh grace — CarConnectivity cannot authenticate no matter
            # how active SSL looks.  Do NOT let pipeline_active mark healthy.
            status = "critical"
        elif ((tokens_fresh or pipeline_active or tokens_valid)
              and frida_ok and self._consecutive_api_failures == 0):
            status = "healthy"
        elif (
            token_age_min is not None
            and token_age_min > 30
            and self._recovery_attempts_since_success >= 2
        ):
            status = "dead"
        elif (
            (token_age_min is not None and token_age_min > 15)
            or self._consecutive_api_failures >= 2
        ):
            status = "critical"
        elif not tokens_fresh or not frida_ok or self._consecutive_api_failures > 0:
            status = "degraded"
        else:
            status = "healthy"

        if self._maintenance.is_set():
            status = "auto_paused" if self._auto_paused else "maintenance"

        health = {
            "status": status,
            "frida": frida_status,
            "tokens_fresh": tokens_fresh,
            "tokens_valid": tokens_valid,
            "on_screen": self._car_on_screen(),
            "pipeline_active": pipeline_active,
            "starved_min": starved_min,
            "token_age_min": token_age_min,
            "last_token_at": (
                self._last_token_time.isoformat()
                if self._last_token_time
                else None
            ),
            "api_failures": self._consecutive_api_failures,
            "api_age_min": api_age_min,
            "login_failures": self._consecutive_login_failures,  # v1.61.0
            "auto_paused": self._auto_paused,                    # v1.61.0
            "recovery_attempts": self._recovery_attempts_since_success,
            "timestamp": now.isoformat(),
        }
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/pipeline_health",
            json.dumps(health),
            retain=True,
        )

    # ── Periodic vehicle swap ──────────────────────────────────────
    def _periodic_vehicle_swap(self, force=False):
        """Rotate the VW app to the next vehicle so Frida captures fresh
        tokens for all vehicles (not just whichever one the app landed on).

        Called from the keepalive loop.  Skips silently when:
          - vehicle swap is disabled
          - not enough time has elapsed since the last swap
          - the next vehicle still holds a valid token (see
            _vehicle_swap_due)
          - a UI remote start is in progress (_ui_rst_lock held)
          - maintenance mode is active
          - fewer than 2 vehicles are known
          - the phone is down or Frida is detached

        force=True (vw/cmd/vehicle_swap "now") swaps regardless of the
        time and of the next vehicle's token.
        """
        if not self._vehicle_swap_enabled:
            return

        # Populate swap list from discovered vehicle_ids (once we know them)
        with self._lock:
            known_vids = list(self.vehicle_ids)
        if len(known_vids) < 2:
            return  # nothing to rotate

        if sorted(self._swap_vehicle_list) != sorted(known_vids):
            self._swap_vehicle_list = list(known_vids)
            self._swap_vehicle_index = 0
            log.info("VEHICLE_SWAP: Vehicle list updated: %s",
                     [v[:8] for v in self._swap_vehicle_list])

        # Check time elapsed, and that the next car needs a token
        now = datetime.now()
        if not force:
            due = self._vehicle_swap_due()
            if due is None:
                return
            if now < due:
                self._log_swap_waiting_for_token(now)
                return  # too soon

        # Skip if maintenance mode is on (another UI flow is running)
        if self._maintenance.is_set():
            log.debug("VEHICLE_SWAP: Skipping — maintenance mode active")
            return

        # Skip if a UI remote start is in progress.  Try to acquire the
        # lock non-blocking — if we can't, a remote start is running and
        # we must not interfere.  Daniel's rule: let the start phase
        # finish before swapping.
        if not hasattr(self, '_ui_rst_lock'):
            self._ui_rst_lock = threading.Lock()
        if not self._ui_rst_lock.acquire(blocking=False):
            log.info("VEHICLE_SWAP: Skipping — UI remote start in progress")
            return
        # Release immediately — we just needed to check, not hold it
        # during the swap.  The swap uses _switch_vehicle which sets
        # maintenance mode internally if needed.
        self._ui_rst_lock.release()

        # Skip if Frida is not attached (tokens can't be captured anyway)
        if self.session is None or self.script is None:
            log.debug("VEHICLE_SWAP: Skipping — Frida not attached")
            return

        # Determine next vehicle: the one after the car the app is showing
        next_vid = self._next_swap_car()
        next_idx = self._swap_vehicle_list.index(next_vid)

        # Map short IDs to names for logging
        vid_names = {"702b3cc5": "Buzz", "90bf07c5": "Atlas"}
        next_name = vid_names.get(next_vid[:8], next_vid[:8])

        log.info("VEHICLE_SWAP: Rotating to %s (%s) — interval %d min",
                 next_name, next_vid[:16], self._vehicle_swap_interval)

        self._last_vehicle_swap = now
        self._swap_vehicle_index = next_idx

        # Publish swap status
        self.mqttc.publish(
            f"{MQTT_TOPIC_PREFIX}/vehicle_swap",
            json.dumps({
                "status": "swapping",
                "target": next_vid,
                "target_name": next_name,
                "timestamp": now.isoformat(),
            }),
            retain=True,
        )

        try:
            self._switch_vehicle(next_vid)
            log.info("VEHICLE_SWAP: Swap to %s complete", next_name)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/vehicle_swap",
                json.dumps({
                    "status": "completed",
                    "target": next_vid,
                    "target_name": next_name,
                    "timestamp": datetime.now().isoformat(),
                }),
                retain=True,
            )
        except Exception as e:
            log.error("VEHICLE_SWAP: Failed to swap to %s: %s",
                      next_name, e, exc_info=True)
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/vehicle_swap",
                json.dumps({
                    "status": "error",
                    "target": next_vid,
                    "target_name": next_name,
                    "error": str(e),
                    "timestamp": datetime.now().isoformat(),
                }),
                retain=True,
            )

    # ── Planned restart of the VW app ────────────────────────────────
    def _app_restart_plan(self):
        """The planned restart in words: "sun at 03:00", "daily at 04:30",
        "none"."""
        if not self._app_restart_days:
            return "none"
        if len(self._app_restart_days) == 7:
            days = "daily"
        else:
            days = ",".join(_WEEKDAY_NAMES[day][:3]
                            for day in sorted(self._app_restart_days))
        return "%s at %02d:%02d" % (days, self._app_restart_time[0],
                                    self._app_restart_time[1])

    def _next_planned_restart(self):
        """When the plan restarts the app next, or None without a plan."""
        if not self._app_restart_days:
            return None
        return _restart_slot_after(datetime.now(), self._app_restart_days,
                                   self._app_restart_time)

    def _seconds_to_planned_restart(self):
        """Seconds until the keepalive should next look at restarting the
        app at its planned time of day: on the planned days, and on every
        day while memory is watched (see _quiet_time_slot).  None when
        there is neither."""
        days = self._app_restart_days
        if self._app_restart_on_low_memory:
            days = frozenset(range(7))
        if not days:
            return None
        coming = _restart_slot_after(datetime.now(), days, self._app_restart_time)
        return (coming - datetime.now()).total_seconds()

    def _planned_restart_slot(self, now):
        """The planned restart that is due now: its time, or None.

        It is due from its time on, for PLANNED_RESTART_WINDOW_HOURS, until
        it has been dealt with.  One that could not be done in that time is
        dropped: the next one comes with the plan, and the memory check
        restarts the app before then if it has to.
        """
        if not self._app_restart_days:
            return None
        slot = _restart_slot_at_or_before(now, self._app_restart_days,
                                          self._app_restart_time)
        if slot is None or slot == self._planned_restart_handled:
            return None
        if now - slot > timedelta(hours=PLANNED_RESTART_WINDOW_HOURS):
            if self._started_at <= slot:  # the relay was running then
                coming = self._next_planned_restart()
                log.info("APP_RESTART: the restart planned for %s could not "
                         "be done within %d hours and is dropped (next: %s)",
                         slot.strftime("%a %H:%M"), PLANNED_RESTART_WINDOW_HOURS,
                         coming.strftime("%a %Y-%m-%d %H:%M") if coming else "none")
            self._planned_restart_handled = slot
            return None
        return slot

    def _quiet_time_slot(self, now):
        """Today's planned time of day, while it is due for a look at the
        app's memory: from that time on, for PLANNED_RESTART_WINDOW_HOURS,
        until it has been dealt with.  None otherwise, and when memory is
        not watched.

        The planned time is the quiet hour the user picked.  A heap that
        is filling up (APP_HEAP_QUIET_RESTART_PCT) gets its restart then,
        on any day of the week, so that it does not come at some hour of
        the day when memory has become tight.
        """
        if not self._app_restart_on_low_memory:
            return None
        slot = _restart_slot_at_or_before(now, frozenset(range(7)),
                                          self._app_restart_time)
        if slot is None or slot == self._quiet_time_handled:
            return None
        if now - slot > timedelta(hours=PLANNED_RESTART_WINDOW_HOURS):
            self._quiet_time_handled = slot
            return None
        return slot

    def _read_app_memory(self):
        """One reading of the VW app's memory (see _parse_app_memory), with
        the app's heap limit added.  None when the phone cannot be read or
        the app is not running."""
        try:
            r = subprocess.run(
                ["adb", "shell", _APP_MEMORY_COMMAND.format(pkg=VW_PACKAGE)],
                capture_output=True, text=True, timeout=30)
            mem = _parse_app_memory(r.stdout, VW_PACKAGE, datetime.now())
        except Exception as e:
            log.debug("APP_MEMORY: reading failed: %s", e)
            return None
        if mem is None:
            return None
        if self._app_heap_limit_mb is None:
            try:
                r = subprocess.run(
                    ["adb", "shell", _APP_HEAP_LIMIT_COMMAND.format(pkg=VW_PACKAGE)],
                    capture_output=True, text=True, timeout=30)
                self._app_heap_limit_mb = _parse_heap_limit_mb(r.stdout)
            except Exception as e:
                log.debug("APP_MEMORY: reading the heap limit failed: %s", e)
        if self._app_heap_limit_mb:
            mem["java_heap_limit_mb"] = round(self._app_heap_limit_mb)
        return mem

    def _publish_app_memory(self, mem):
        """Put a reading of the app's memory (None: it could not be read)
        and the restart plan on vw/app_memory, retained."""
        coming = self._next_planned_restart()
        report = {
            "checked_at": datetime.now().isoformat(timespec="seconds"),
            "running": mem is not None,
        }
        if mem is not None:
            report.update(mem)
            report["started_at"] = mem["started_at"].isoformat(timespec="seconds")
            report["uptime_h"] = round(mem["uptime_s"] / 3600, 1)
            if mem.get("java_heap_mb") is not None and mem.get("java_heap_limit_mb"):
                report["java_heap_pct"] = round(
                    mem["java_heap_mb"] * 100 / mem["java_heap_limit_mb"], 1)
            report["tight"] = _app_memory_tight(mem)
            report["filling"] = _app_memory_filling(mem)
        report.update({
            "planned_restart": self._app_restart_plan(),
            "next_planned_restart": (coming.isoformat(timespec="seconds")
                                     if coming else None),
            "restart_when_tight": self._app_restart_on_low_memory,
            "last_restart": self._last_app_restart,
        })
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/app_memory",
                           json.dumps(report), retain=True)

    def _report_app_memory(self):
        """Read the app's memory, log it and publish it.  Returns the
        reading (None when it could not be read)."""
        mem = self._read_app_memory()
        if mem is None:
            log.info("APP_MEMORY: cannot read the VW app's memory (phone "
                     "away, or the app is not running)")
        else:
            log.info("APP_MEMORY: %s", _describe_app_memory(mem))
        self._publish_app_memory(mem)
        return mem

    def _app_restart_blocked(self):
        """What stands in the way of restarting the app right now, in
        words, or None."""
        if self._maintenance.is_set():
            return "the relay is paused"
        if not hasattr(self, '_ui_rst_lock'):
            self._ui_rst_lock = threading.Lock()
        if not self._ui_rst_lock.acquire(blocking=False):
            return "a remote start is running"
        self._ui_rst_lock.release()
        if self._login_flow_active:
            return "a login is in progress"
        if self._keepalive_recovering:
            return "a recovery is running"
        if self._climate_in_flight:
            return "a climate command is running"
        if not self._adb_check():
            return "the phone cannot be reached"
        return None

    def _restart_app(self, reason, why, before=None):
        """Restart the VW app on purpose and report it on vw/app_restart.

        The same steps as a recovery (_wake_app_full_restart: stop, start,
        attach Frida, back to the car's screen), but nothing has failed:
        it is not counted as a recovery attempt, and the Frida detach it
        causes is expected.  The app is asked back to the car it was
        showing (it may come up on the list of cars), so that the rotation
        carries on where it was.  Should it come up on another car, the
        rotation goes on from that one (see _car_on_screen).

        reason: "schedule", "memory" or "command"; why: the same in words
        for the log.  Returns True when the app is back with Frida
        attached.  When it is not, the keepalive finds it at its next
        cycle like any other app that has gone away.
        """
        car = self._car_on_screen()
        started = datetime.now()
        log.info("APP_RESTART: restarting the VW app (%s)%s", why,
                 "" if before is None else " — " + _describe_app_memory(before))
        self._app_restart_requested = False
        self._app_restart_running = True
        self._keepalive_recovering = True
        self.session = None
        self.script = None
        self._prev_frida_diag = None
        try:
            self._wake_app_full_restart(target_vid=car)
        finally:
            self._keepalive_recovering = False
            self._app_restart_running = False
        ok = self.session is not None and self.script is not None
        took = round((datetime.now() - started).total_seconds())
        if reason == "memory":
            self._last_memory_restart = started

        after = self._read_app_memory()
        self._last_app_memory_check = datetime.now()
        self._last_app_restart = {
            "at": started.isoformat(timespec="seconds"),
            "reason": reason,
            "why": why,
            "ok": ok,
            "took_s": took,
            "app_mb_before": before.get("rss_mb") if before else None,
            "app_mb_after": after.get("rss_mb") if after else None,
            "java_heap_mb_before": before.get("java_heap_mb") if before else None,
            "java_heap_mb_after": after.get("java_heap_mb") if after else None,
        }
        self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/app_restart",
                           json.dumps(dict(self._last_app_restart, status="done" if ok else "failed")),
                           retain=True)
        self._publish_app_memory(after)
        if ok:
            log.info("APP_RESTART: done in %d s — the app is back and Frida "
                     "is attached%s", took,
                     "" if after is None else " (" + _describe_app_memory(after) + ")")
        else:
            log.warning("APP_RESTART: the app is not back with Frida attached "
                        "after %d s — the keepalive takes it from here", took)
        return ok

    def _app_restart_check(self):
        """Once per keepalive cycle: read the app's memory when that is due
        (every APP_MEMORY_CHECK_MINUTES) and restart the app when a
        restart is due.

        A restart is due when one was asked for (vw/cmd/app_restart), at
        the planned times, at the planned time of day on any day once the
        app's heap is filling up, and at once when memory is tight.
        Returns True when the app was restarted; the cycle ends there.
        """
        now = datetime.now()
        mem = None
        if (self._last_app_memory_check is None
                or now - self._last_app_memory_check
                >= timedelta(minutes=APP_MEMORY_CHECK_MINUTES)):
            self._last_app_memory_check = now
            mem = self._report_app_memory()

        reason = why = None
        tight_now = False
        if self._app_restart_requested:
            reason, why = "command", "asked for by command"
        else:
            slot = self._planned_restart_slot(now)
            if slot is not None:
                if mem is None:
                    mem = self._read_app_memory()
                if mem is None:
                    return False  # nothing to go by: the next cycle looks again
                if mem["started_at"] >= slot:
                    log.info("APP_RESTART: the restart planned for %s is not "
                             "needed — the app was started at %s",
                             slot.strftime("%a %H:%M"),
                             mem["started_at"].strftime("%H:%M"))
                    self._planned_restart_handled = slot
                    self._quiet_time_handled = slot
                elif mem["uptime_s"] < APP_RESTART_MIN_APP_AGE_MIN * 60:
                    log.info("APP_RESTART: the restart planned for %s is "
                             "left out — the app was started only %d "
                             "minutes ago", slot.strftime("%a %H:%M"),
                             mem["uptime_s"] // 60)
                    self._planned_restart_handled = slot
                    self._quiet_time_handled = slot
                else:
                    reason, why = "schedule", "planned for %s" % slot.strftime("%a %H:%M")
            quiet = self._quiet_time_slot(now) if reason is None else None
            if quiet is not None:
                # The quiet time of day: restart now if the heap is filling
                # up, whatever day it is.
                if mem is None:
                    mem = self._read_app_memory()
                if mem is None:
                    return False  # the next cycle looks again
                filling = _app_memory_filling(mem)
                if (filling
                        and mem["uptime_s"] >= APP_RESTART_MIN_APP_AGE_MIN * 60
                        and (self._last_memory_restart is None
                             or now - self._last_memory_restart
                             >= timedelta(hours=APP_MEMORY_RESTART_GAP_HOURS))):
                    reason, why = "memory", "memory is filling up: " + filling
                else:
                    self._quiet_time_handled = quiet
            if reason is None and mem is not None and self._app_restart_on_low_memory:
                tight = _app_memory_tight(mem)
                if tight:
                    held_back = None
                    if mem["uptime_s"] < APP_RESTART_MIN_APP_AGE_MIN * 60:
                        held_back = ("the app was started only %d minutes ago"
                                     % (mem["uptime_s"] // 60))
                    elif (self._last_memory_restart is not None
                          and now - self._last_memory_restart
                          < timedelta(hours=APP_MEMORY_RESTART_GAP_HOURS)):
                        held_back = ("the app was already restarted for memory at %s"
                                     % self._last_memory_restart.strftime("%H:%M"))
                    if held_back is None:
                        reason, why = "memory", "memory is tight: " + tight
                        tight_now = True
                    elif (self._memory_held_logged is None
                          or now - self._memory_held_logged
                          >= timedelta(hours=APP_MEMORY_RESTART_GAP_HOURS)):
                        self._memory_held_logged = now
                        log.warning("APP_MEMORY: memory is tight (%s), but %s — "
                                    "another restart would not help, so the "
                                    "app is left running", tight, held_back)
        if reason is None:
            return False

        blocked = self._app_restart_blocked()
        if blocked:
            if self._app_restart_waiting != (reason, blocked):
                self._app_restart_waiting = (reason, blocked)
                log.info("APP_RESTART: a restart of the VW app is due (%s) "
                         "but %s — waiting", why, blocked)
            if tight_now:
                # Look again with the next cycle, not in half an hour.
                self._last_app_memory_check = None
            return False
        self._app_restart_waiting = None

        if mem is None:
            mem = self._read_app_memory()  # for the before and after figures
        self._restart_app(reason, why, mem)
        # Whatever the restart was for, it also does for a planned one
        # that is due, and for today's look at a filling heap.
        slot = self._planned_restart_slot(datetime.now())
        if slot is not None:
            self._planned_restart_handled = slot
        quiet = self._quiet_time_slot(datetime.now())
        if quiet is not None:
            self._quiet_time_handled = quiet
        return True

    # ── Keep-alive loop ─────────────────────────────────────────────
    def _keepalive_loop_safe(self):
        """Wrapper ensuring the keepalive thread never dies silently.
        If _keepalive_loop crashes from an unhandled exception, log it
        and restart the loop after a brief pause."""
        while self._running:
            try:
                self._keepalive_loop()
                break  # normal exit (self._running went False)
            except Exception as e:
                log.error("KEEPALIVE: Thread crashed — restarting in 10s: %s",
                          e, exc_info=True)
                time.sleep(10)

    def _keepalive_loop(self):
        """Every 5 minutes, check token freshness.  When stale, recover
        aggressively: wake → force-restart → re-login with short waits
        between retries so total recovery stays under ~5 min."""
        no_token_count = 0
        # What is due already when the loop starts gets its turn with the
        # first cycle, as always.  Only what comes due during a cycle is
        # given one right away (see _next_keepalive_wait).
        self._hurried_for = self._late_for_cycle()

        while self._running:
            # Wait up to 3 minutes, or sooner if a token is about to expire
            # or the vehicle swap is due.
            # _recovery_event wakes us immediately when _on_detached fires.
            self._recovery_event.wait(timeout=self._next_keepalive_wait())
            self._recovery_event.clear()

            # ── Maintenance mode: pause all screen-touching recovery so a
            #    long-running UI task (Google account refresh) can run alone.
            if self._maintenance.is_set():
                log.info("KEEPALIVE: maintenance mode active — skipping cycle")
                continue

            # ── Phone health check (early detection) ──
            phone_health = self._check_phone_health()
            in_trouble, trouble_reason = self._is_phone_in_trouble(phone_health)

            if in_trouble:
                if self._phone_down_since is None:
                    self._phone_down_since = datetime.now()
                    log.warning("PHONE HEALTH: Phone issue detected: %s", trouble_reason)

                down_minutes = (datetime.now() - self._phone_down_since).total_seconds() / 60

                # Publish phone health status
                self.mqttc.publish(
                    f"{MQTT_TOPIC_PREFIX}/phone_health",
                    json.dumps({
                        "status": "down",
                        "reason": trouble_reason,
                        "down_minutes": round(down_minutes, 1),
                        "service_count": phone_health["service_count"] if phone_health else 0,
                    }),
                    retain=True,
                )

                # After 10 minutes down, attempt auto-recovery
                if down_minutes >= 10 and trouble_reason in ("rescue_mode", "low_services", "not_booted"):
                    if not self._phone_recovery_in_progress:
                        log.warning("PHONE HEALTH: Phone down %.0f min — starting auto-recovery", down_minutes)
                        threading.Thread(
                            target=self._auto_recover_phone,
                            args=(trouble_reason,),
                            daemon=True,
                        ).start()

                # After 15 minutes down, notify user (regardless of recovery attempt)
                if down_minutes >= 15 and not self._phone_down_notified:
                    self._phone_down_notified = True
                    log.error("PHONE HEALTH: Phone down %.0f min — notifying user", down_minutes)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/phone_health",
                        json.dumps({
                            "status": "critical",
                            "reason": trouble_reason,
                            "down_minutes": round(down_minutes, 1),
                            "message": f"Phone {trouble_reason} for {round(down_minutes)} min. Auto-recovery {'in progress' if self._phone_recovery_in_progress else 'attempted'}.",
                        }),
                        retain=True,
                    )

                # Skip the rest of keepalive if phone is down
                if trouble_reason != "ok":
                    continue
            else:
                # Phone is healthy — clear down state
                if self._phone_down_since is not None:
                    down_dur = (datetime.now() - self._phone_down_since).total_seconds() / 60
                    log.info("PHONE HEALTH: Phone recovered after %.0f min", down_dur)
                    self.mqttc.publish(
                        f"{MQTT_TOPIC_PREFIX}/phone_health",
                        json.dumps({"status": "healthy", "service_count": phone_health["service_count"]}),
                        retain=True,
                    )
                self._phone_down_since = None
                self._phone_down_notified = False

            # ── Frida health check (safety net) ──
            if self.session is None or self.script is None:
                log.warning("KEEPALIVE: Frida session/script is gone — "
                            "attempting recovery...")
                try:
                    self._ensure_frida_server()
                    if self._attach_frida_safe():
                        log.info("KEEPALIVE: Frida recovered successfully")
                        self.mqttc.publish(
                            f"{MQTT_TOPIC_PREFIX}/status",
                            "connected", retain=True)
                    else:
                        log.error("KEEPALIVE: Frida recovery failed — "
                                  "will retry next cycle")
                except Exception as e:
                    log.error("KEEPALIVE: Frida recovery error: %s", e)

            # ── Frida silent-detach detection (v3.2 — diagnostic-aware) ──
            # With native SSL hooks (compiled agent v3.2+), hooks are permanent
            # and do NOT auto-unhook.  "No fresh token" usually means the app
            # simply hasn't made OIDC calls — NOT that hooks are broken.
            #
            # Use diagnostic counters from rehook() to distinguish:
            #   - SSL activity present → hooks alive, just no OIDC traffic
            #   - Zero SSL activity → hooks may be dead (process recycled)
            #
            # When direct IDP refresh is available (refresh_token + code_verifier
            # captured), we don't need Frida for ongoing token refresh at all,
            # so extend the timeout to 55 min (just before token expiry).
            elif self.session is not None and self._last_token_time:
                silent_detach_age = (datetime.now() - self._last_token_time).total_seconds() / 60
                recovery_cooldown_ok = (
                    self._last_recovery_time is None
                    or (datetime.now() - self._last_recovery_time).total_seconds() > 360  # 6 min
                )

                # Determine appropriate timeout based on state.
                #
                # After a restart of the relay the verifier is missing until
                # the app's next token exchange has been captured: the copy
                # in the retained vw/token_relay message does not survive,
                # because the publish from the auth_header handler that
                # follows right after it leaves it out.  So the
                # shorter limits below apply from a start until the hooks
                # have shown that they capture a token exchange (at most
                # 30 minutes), and 55 minutes from then on.  The direct
                # refresh the verifier was for is switched off; this check
                # is the one place where it still counts.  Keeping the
                # verifier across restarts would switch the shorter limits
                # off for good.
                has_direct_refresh = bool(self.refresh_token and self.code_verifier)
                ssl_active = self._frida_hooks_have_ssl_activity()

                if has_direct_refresh:
                    # Direct IDP refresh available — Frida only needed for
                    # initial capture.  Use long timeout (55 min).
                    detach_threshold = 55
                elif ssl_active is True:
                    # Hooks alive (SSL traffic flowing) but no token traffic.
                    # App hasn't made OIDC calls yet — normal.  Use 30 min.
                    detach_threshold = 30
                elif ssl_active is None:
                    # getStats() threw an exception — script object exists but
                    # is broken/unreachable (genuine silent detach).
                    detach_threshold = 8
                else:
                    # No SSL activity — hooks may actually be dead.
                    detach_threshold = 8

                if silent_detach_age > detach_threshold and recovery_cooldown_ok:
                    # Re-check maintenance — may have been set during this cycle
                    if self._maintenance.is_set():
                        log.info("KEEPALIVE: maintenance mode active — skipping silent-detach recovery")
                        continue
                    log.warning(
                        "KEEPALIVE: Frida session alive but no fresh token "
                        "in %.0f min (threshold=%.0f, direct_refresh=%s, ssl_active=%s) "
                        "— likely silent detach. "
                        "Force-restarting app + reattaching Frida...",
                        silent_detach_age, detach_threshold,
                        has_direct_refresh, ssl_active)
                    self._last_recovery_time = datetime.now()
                    try:
                        self._keepalive_recovering = True
                        self.session = None
                        self.script = None
                        self._prev_frida_diag = None  # reset diag on recovery
                        self._wake_app_full_restart()
                        if self.session is not None and self.script is not None:
                            log.info("KEEPALIVE: Frida recovered from silent detach")
                            self.mqttc.publish(
                                f"{MQTT_TOPIC_PREFIX}/status",
                                "connected", retain=True)
                        else:
                            log.error("KEEPALIVE: Silent-detach recovery failed — "
                                      "will retry next cycle")
                    except Exception as e:
                        log.error("KEEPALIVE: Silent-detach recovery error: %s", e)
                    finally:
                        self._keepalive_recovering = False
                elif silent_detach_age > detach_threshold and not recovery_cooldown_ok:
                    cooldown_remaining = 360 - (datetime.now() - self._last_recovery_time).total_seconds()
                    log.info(
                        "KEEPALIVE: No fresh token in %.0f min (threshold=%.0f) but recovery "
                        "cooldown active (%.0fs remaining) — waiting...",
                        silent_detach_age, detach_threshold, cooldown_remaining)
                elif silent_detach_age > 5:
                    # Log at debug level when approaching threshold
                    log.debug(
                        "KEEPALIVE: Token age %.0f min (threshold=%.0f, "
                        "direct_refresh=%s, ssl_active=%s)",
                        silent_detach_age, detach_threshold,
                        has_direct_refresh, ssl_active)

            # Must run before anything below that restarts the app
            if self._handle_pending_login():
                continue

            # ── Consumer-starvation guard (v1.58.0) ──────────────────
            # The silent-detach check above keys on _last_token_time,
            # which is bumped by ANY auth_header bearer token the app
            # emits over SSL.  So ongoing app traffic ("pipeline active")
            # can mask a stalled OIDC pipeline: CarConnectivity consumes
            # vw/token_relay and starves the moment EVERY token we hold is
            # expired — no matter how much SSL traffic is flowing.  That is
            # the exact failure that silently skipped a morning climate
            # pre-heat: entities went unavailable while the watchdog still
            # judged the pipeline "healthy" from auth-header echoes.
            #
            # This guard fires on the true-starvation signal — the newest
            # token we hold is expired by more than STARVE_GRACE_MIN — and
            # forces recovery REGARDLESS of SSL/traffic activity.  It keys
            # on token *expiry*, not publish time, so a still-valid retained
            # token never false-triggers it, and the ~7-min normal post-
            # expiry staggered-refresh gap stays well under the grace.
            STARVE_GRACE_MIN = 15  # > the ~7-min normal post-expiry gap
            with self._lock:
                _starve_exp = [t["expiry"] for t in self.tokens.values()]
                if self.global_expiry:
                    _starve_exp.append(self.global_expiry)
                _newest_expiry = max(_starve_exp) if _starve_exp else None
            if _newest_expiry is not None:
                starved_min = (datetime.now() - _newest_expiry).total_seconds() / 60
                starve_cooldown_ok = (
                    self._last_recovery_time is None
                    or (datetime.now() - self._last_recovery_time).total_seconds() > 360
                )
                if (starved_min > STARVE_GRACE_MIN
                        and starve_cooldown_ok
                        and not self._keepalive_recovering
                        and not self._maintenance.is_set()):
                    ssl_active_now = self._frida_hooks_have_ssl_activity()
                    self._consecutive_starvation_recoveries += 1
                    log.error(
                        "KEEPALIVE: CONSUMER STARVATION #%d — every captured "
                        "token expired %.0f min ago (grace=%d, ssl_active=%s). "
                        "App may be emitting auth headers while OIDC refresh "
                        "is stalled, so the pipeline looks active but no VALID "
                        "token is reaching CarConnectivity.  Forcing recovery "
                        "regardless of SSL activity...",
                        self._consecutive_starvation_recoveries,
                        starved_min, STARVE_GRACE_MIN, ssl_active_now)
                    # Surface it so the HA staleness alert fires too.
                    try:
                        self.mqttc.publish(
                            f"{MQTT_TOPIC_PREFIX}/pipeline_health",
                            json.dumps({
                                "status": "critical",
                                "reason": "consumer_starvation",
                                "starved_min": round(starved_min, 1),
                                "ssl_active": ssl_active_now,
                                "recovery_attempt": self._consecutive_starvation_recoveries,
                                "timestamp": datetime.now().isoformat(),
                            }),
                            retain=True,
                        )
                    except Exception as e:
                        log.debug("Starvation health publish failed: %s", e)

                    # ── v1.61.5: Play Store crash recovery ──
                    # Play Store crash loops block OIDC token exchange,
                    # causing starvation.  Fix the crash before generic
                    # recovery so the app can actually get tokens.
                    playstore_fixed = False
                    try:
                        playstore_fixed = self._fix_playstore_crash()
                    except Exception as e:
                        log.warning("STARVATION: Play Store crash check failed: %s", e)

                    if playstore_fixed:
                        # Phone is rebooting — wait for it to come back
                        log.info("STARVATION: Play Store crash fixed — "
                                 "waiting for phone reboot (~90s)")
                        time.sleep(90)
                        # Wait for ADB to reconnect (up to 2 more minutes)
                        adb_ok = False
                        for _adb_wait in range(12):
                            try:
                                r = subprocess.run(
                                    ["adb", "shell", "echo", "ok"],
                                    capture_output=True, text=True, timeout=5)
                                if r.returncode == 0 and "ok" in (r.stdout or ""):
                                    adb_ok = True
                                    break
                            except Exception:
                                pass
                            time.sleep(10)
                        if adb_ok:
                            log.info("STARVATION: Phone back — disabling autofill + clearing GMS data")
                            self._disable_autofill()
                            try:
                                subprocess.run(
                                    ["adb", "shell", "pm", "clear",
                                     "com.google.android.gms"],
                                    capture_output=True, text=True, timeout=15)
                            except Exception as e:
                                log.warning("STARVATION: GMS clear failed: %s", e)
                            time.sleep(5)
                            # Try Play Store auto sign-in
                            try:
                                self._playstore_signin_attempted = False  # reset for this cycle
                                self._attempt_playstore_signin()
                            except Exception as e:
                                log.warning("STARVATION: Play Store sign-in failed: %s", e)
                            time.sleep(5)
                        else:
                            log.warning("STARVATION: Phone didn't come back after reboot")

                    # ── Generic recovery: restart app + Frida ──
                    self._last_recovery_time = datetime.now()
                    try:
                        self._keepalive_recovering = True
                        self._starvation_recovery_active = True  # let _wake_app_full_restart bypass maintenance check
                        self.session = None
                        self.script = None
                        self._prev_frida_diag = None  # reset diag on recovery
                        self._wake_app_full_restart()
                        if self.session is not None and self.script is not None:
                            log.info("KEEPALIVE: Recovered from consumer "
                                     "starvation — fresh tokens should flow")
                            self.mqttc.publish(
                                f"{MQTT_TOPIC_PREFIX}/status",
                                "connected", retain=True)
                        else:
                            log.error("KEEPALIVE: Starvation recovery failed — "
                                      "will retry after cooldown")
                            # v1.61.5: Notify user on failed recovery
                            if not self._starvation_notified:
                                self._starvation_notified = True
                                msg = (
                                    f"VW Token Relay: No OIDC tokens captured "
                                    f"for {round(starved_min)} min. Recovery "
                                    f"attempt #{self._consecutive_starvation_recoveries} "
                                    f"failed. "
                                    f"{'Play Store crash was fixed but ' if playstore_fixed else ''}"
                                    f"Frida could not reattach. "
                                    f"Check phone — may need manual intervention."
                                )
                                try:
                                    self.mqttc.publish(
                                        f"{MQTT_TOPIC_PREFIX}/notify",
                                        json.dumps({
                                            "priority": "normal",
                                            "title": "VW Relay: Token Starvation",
                                            "message": msg,
                                        }),
                                    )
                                    log.info("STARVATION: Push notification sent")
                                except Exception as e:
                                    log.warning("STARVATION: Notification failed: %s", e)
                    except Exception as e:
                        log.error("KEEPALIVE: Starvation recovery error: %s", e)
                        # v1.61.5: Also notify on exception
                        if not self._starvation_notified:
                            self._starvation_notified = True
                            try:
                                self.mqttc.publish(
                                    f"{MQTT_TOPIC_PREFIX}/notify",
                                    json.dumps({
                                        "priority": "normal",
                                        "title": "VW Relay: Token Starvation",
                                        "message": (
                                            f"VW Token Relay: No OIDC tokens for "
                                            f"{round(starved_min)} min. Recovery "
                                            f"crashed: {e}. Check phone."
                                        ),
                                    }),
                                )
                            except Exception:
                                pass
                    finally:
                        self._keepalive_recovering = False
                        self._starvation_recovery_active = False
                    self._publish_pipeline_health()
                    continue

            self._drop_dead_tokens()

            with self._lock:
                has_any_token = bool(self.tokens) or self.global_token

            # ── Planned restart of the VW app, and its memory ──
            # Before the swap and the reopen: a restarted app renews what
            # has run out the way a reopened one does, and what comes due
            # while it restarts gets the next cycle.
            try:
                if self._app_restart_check():
                    continue
            except Exception as e:
                log.error("KEEPALIVE: App restart check error (non-fatal): %s", e)

            # ── Periodic vehicle swap ──
            # Rotate between vehicles so both get fresh tokens.
            # Must run BEFORE the token-refresh block, which can
            # 'continue' on success and would skip this code.
            try:
                self._periodic_vehicle_swap()
            except Exception as e:
                log.error("KEEPALIVE: Vehicle swap error (non-fatal): %s", e)

            # Only the tokens that should be valid now count.  The token of
            # a car the app is not showing runs out between its turns in the
            # rotation; that is not something to recover from.  Asked after
            # the swap: the swap is the renewal, and the car it brought on
            # screen is the one to judge.  (Asked before it, the answer was
            # about the car that had just left, and every swap was followed
            # by a wake of the app for a token it no longer needed.)
            needs_refresh = self._refresh_due()

            # ── Try gentle reopen before force-restart ──
            if needs_refresh and has_any_token:
                if self._reopen_app_if_expired():
                    log.info("Token renewed by reopening the app")
                    no_token_count = 0
                    continue

            if needs_refresh or not has_any_token:
                # Re-check maintenance — may have been set mid-cycle
                if self._maintenance.is_set():
                    log.info("KEEPALIVE: maintenance mode active — skipping token refresh")
                    continue
                # ── Step 1: wake the running app (~30s) ──
                log.info("Tokens expiring/missing, waking app for refresh...")
                self._rehook_frida()
                self._wake_app()
                time.sleep(30)

                if self._tokens_are_fresh():
                    no_token_count = 0
                    self._login_flow_active = None  # login succeeded
                    continue

                # ── v1.53.11: Skip force-restart when pipeline is active ──
                # Global and vehicle tokens refresh on staggered ~75-min
                # cycles with ~15-min offset.  One token being expired while
                # another is valid is NORMAL — not a failure.  The old
                # "all tokens fresh" gate triggered force-restart during
                # these routine gaps, which killed the app's own internal
                # OIDC refresh and made things worse.
                #
                # New logic: if we captured ANY auth_header token recently
                # (<12 min), the Frida pipeline is alive and the app is
                # actively refreshing.  Don't force-restart — wait for
                # the staggered refresh to complete.
                pipeline_active = self._token_pipeline_active()

                any_actually_expired = self._expected_token_expired()
                token_overdue = self._expected_token_overdue()

                if pipeline_active and has_any_token:
                    # v1.61.4: Vehicle tokens (Atlas, Buzz) refresh on
                    # ~65-min cycles with ~30-min lifetime, so they are
                    # routinely expired for ~35 min between refreshes.
                    # The global OIDC token refreshes every ~30 min.
                    # As long as the pipeline captured ANY token recently
                    # (PIPELINE_GRACE_MIN=12), the app is alive and
                    # refreshing — don't force-restart during normal
                    # staggered gaps.  Only escalate when the GLOBAL
                    # token specifically has been expired >5 min (global
                    # refreshes every ~30 min, so >5 min expired means
                    # the OIDC exchange itself is broken).
                    global_expired_min = 0
                    with self._lock:
                        now_exp = datetime.now()
                        if self.global_expiry and now_exp >= self.global_expiry:
                            global_expired_min = (
                                (now_exp - self.global_expiry).total_seconds() / 60)

                    if global_expired_min <= 5:
                        # Pipeline is active and global token is fresh or
                        # only just expired — vehicle tokens are on their
                        # own staggered schedule, don't interfere.
                        log.info("Token pipeline active — skipping "
                                 "force-restart. Staggered refresh in "
                                 "progress (expired=%s, "
                                 "global_expired_age=%.1fmin, "
                                 "next cycle in 3 min)",
                                 any_actually_expired, global_expired_min)
                        no_token_count = 0
                        continue
                    else:
                        log.warning("Pipeline active but GLOBAL token "
                                    "expired %.1f min ago — NOT skipping "
                                    "force-restart (OIDC exchange may be "
                                    "broken)", global_expired_min)
                        # Fall through to force-restart below

                if not token_overdue and has_any_token:
                    # Valid, or run out so recently that the swap or the
                    # reopen that renews it has not had its turn yet.
                    log.info("No token overdue (expired=%s) — leaving the "
                             "renewal to the swap and the reopen "
                             "(skipping force-restart)",
                             any_actually_expired)
                    no_token_count = 0
                    continue

                # ── Check if login flow is active — don't kill it ──
                if self._handle_pending_login():
                    continue

                # ── Step 2: force-restart the app + reattach Frida (~35s) ──
                # Re-check maintenance — pause may have been set during Step 1
                if self._maintenance.is_set():
                    log.info("KEEPALIVE: maintenance mode active — skipping force-restart")
                    continue
                no_token_count += 1
                log.warning("No fresh tokens after wake — force-restarting "
                            "VW app + reattaching Frida (attempt %d)",
                            no_token_count)
                self._recovery_attempts_since_success += 1
                # Invalidate stale Frida session before killing the process.
                # Do NOT call session.detach() — it fires _on_detached in a
                # separate thread which starts a competing reattach loop.
                # Set recovery flag so any stale _on_detached callback skips
                # its own reattach loop.
                self._keepalive_recovering = True
                self.session = None
                self.script = None
                try:
                    # Use _wake_app_full_restart which handles force-stop,
                    # relaunch, Frida reattach, and navigation
                    self._wake_app_full_restart()
                finally:
                    self._keepalive_recovering = False

                if self._tokens_are_fresh():
                    log.info("Token flow recovered after force-restart")
                    no_token_count = 0
                    self._recovery_attempts_since_success = 0
                    self._consecutive_api_failures = 0
                    continue

                # ── Step 3: wait 2 min, try once more (~2.5 min) ──
                if self._maintenance.is_set():
                    log.info("KEEPALIVE: maintenance mode active — skipping retry")
                    continue
                log.warning("Still no tokens — waiting 2 min then retrying")
                time.sleep(120)
                self._rehook_frida()
                self._wake_app()
                time.sleep(30)

                if self._tokens_are_fresh():
                    log.info("Token flow recovered on retry")
                    no_token_count = 0
                    self._recovery_attempts_since_success = 0
                    self._consecutive_api_failures = 0
                    continue

                # ── Step 4: full re-login as last resort ──
                # Only escalate to auto re-login after 3+ failed recovery
                # cycles (~9 min total) AND when we have no id_token
                # (true session expiry). Normal token refreshes take 5-11
                # min via the app's internal OIDC path — don't interrupt.
                if no_token_count < 3:
                    log.info("Recovery attempt %d — app may still be "
                             "refreshing internally. Waiting for next "
                             "keepalive cycle...", no_token_count)
                    continue
                # v1.53.15: Check if id_token is actually VALID, not
                # just present.  A stale id_token from a previous
                # session was blocking auto re-login forever.
                id_token_valid = (self.id_token and
                                  self.global_expiry and
                                  self.global_expiry > datetime.now())
                if id_token_valid:
                    log.info("id_token present and not expired (exp %s) "
                             "— session still valid. Skipping auto "
                             "re-login (attempt %d). App will refresh "
                             "tokens internally.",
                             self.global_expiry.strftime("%H:%M"),
                             no_token_count)
                    no_token_count = 0
                    continue
                log.warning("Persistent auth failure — attempting "
                            "auto re-login (attempt %d)", no_token_count)
                self._auto_relogin()
                no_token_count = 0
                self._recovery_attempts_since_success = 0
                self._consecutive_api_failures = 0
                time.sleep(15)
                self._rehook_frida()
                self._wake_app()
            else:
                no_token_count = 0

            # ── Proactive token validation ──
            # Make a lightweight test API call to verify the token actually works
            # against VW's servers (catches revoked tokens, PI failures, etc.)
            # Test the car the app is showing: its token is the one that
            # should be valid.  A car waiting for its turn in the rotation
            # usually has none, and falling back to the global token for it
            # would test something other than the token in use.
            test_vid = self._car_on_screen()
            if test_vid:
                test_token = self._get_valid_token(test_vid, vehicle_only=True)
                if test_token:
                    test_url = f"{BASE_URL}/rvs/v1/vehicle/{test_vid}"
                    test_headers = {**self._get_api_headers(), "Authorization": f"Bearer {test_token}"}
                    if self.user_id:
                        test_headers["x-user-id"] = self.user_id
                    try:
                        req = Request(test_url, method="GET", headers=test_headers)
                        with urlopen(req, timeout=15) as resp:
                            resp.read()
                        log.debug("Token validation: OK")
                        self._consecutive_api_failures = 0
                        self._last_successful_api_call = datetime.now()
                        self._recovery_attempts_since_success = 0
                    except HTTPError as e:
                        if e.code in (401, 403):
                            self._consecutive_api_failures += 1
                            log.warning("Token validation failed (%d) — "
                                        "consecutive failures: %d",
                                        e.code, self._consecutive_api_failures)
                            if self._consecutive_api_failures >= 3:
                                # Escalate: 3+ consecutive auth failures →
                                # force-restart the app
                                log.warning("Token validation: %d consecutive "
                                            "auth failures — escalating to "
                                            "force-restart",
                                            self._consecutive_api_failures)
                                self._recovery_attempts_since_success += 1
                                self._keepalive_recovering = True
                                self.session = None
                                self.script = None
                                try:
                                    self._wake_app_full_restart()
                                finally:
                                    self._keepalive_recovering = False
                            else:
                                self._rehook_frida()
                                self._wake_app()
                        else:
                            log.debug("Token validation: HTTP %d (non-auth, ignoring)", e.code)
                    except Exception:
                        pass  # network glitch, ignore

            # ── PIF health check ──
            # If no fresh token in 45+ minutes and we haven't rebooted recently,
            # assume Play Integrity is broken → update fingerprint + reboot phone.
            # Only notify the user (via 'critical' status) after auto-fix has been
            # attempted and failed — not on the first degradation.
            pif_status = "healthy"
            # Count from startup until the first token, so a relay that starts
            # with the phone already broken still tries to recover.
            since = self._last_token_time or self._started_at
            if since:
                token_age_min = (datetime.now() - since).total_seconds() / 60
                cooldown_ok = (
                    self._pif_reboot_cooldown is None
                    or (datetime.now() - self._pif_reboot_cooldown).total_seconds() > 1800  # 30min cooldown
                )
                # v1.59.0: A stale token because the app is LOGGED OUT is a login
                # problem, not Play Integrity.  SPIC can read STRONG while tokens
                # are stale purely because the app needs to log back in.  Only treat
                # it as PI loss (and fire _update_pif — which doesn't apply to the
                # own-fingerprint setup and alarms the user) once auto-login has
                # failed repeatedly; that IS a PI-loss signal, since the OIDC token
                # exchange needs a valid PI token.
                login_recovering = (
                    self._last_login_screen_seen is not None
                    and (datetime.now() - self._last_login_screen_seen).total_seconds() < 900  # logged out in last 15 min
                    and self._consecutive_login_failures < 3
                )
                if token_age_min <= 45:
                    # Token is fresh — reset fix counters
                    if self._pif_fix_attempts > 0:
                        log.info("PIF HEALTH: Token refreshed after %d fix attempt(s)", self._pif_fix_attempts)
                    self._pif_fix_attempts = 0
                    if self._last_token_time:  # not the startup baseline
                        self._consecutive_login_failures = 0
                        # v1.61.0: Clear auto-pause on PIF health recovery
                        if self._auto_paused:
                            log.info("AUTO_PAUSE: Token refreshed — clearing auto-pause")
                            self._maintenance.clear()
                            self._auto_paused = False
                            self._auto_pause_notified = False
                            self._playstore_recovery_attempted = False
                            self._playstore_signin_attempted = False
                            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/maintenance", "off", retain=True)
                            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/auto_paused", "off", retain=True)
                elif token_age_min > 45 and login_recovering:
                    # App is logged out and auto-login still has a real chance —
                    # not a PI failure.  Suppress the PIF escalation + user alarm.
                    pif_status = "login_recovering"
                    log.info("PIF HEALTH: token stale %.0f min but app is logging back "
                             "in (login_failures=%d) — logout, not PI loss; skipping "
                             "PIF update", token_age_min, self._consecutive_login_failures)
                elif token_age_min > 45 and cooldown_ok:
                    self._pif_fix_attempts += 1
                    if self._pif_fix_attempts <= 1:
                        # Level 1: Update PIF fingerprint + reboot
                        pif_status = "degraded"
                        log.warning("PIF HEALTH: No fresh token in %.0f min — auto-fix attempt #%d (fingerprint update)",
                                    token_age_min, self._pif_fix_attempts)
                        self._pif_reboot_cooldown = datetime.now()
                        threading.Thread(target=self._update_pif, daemon=True).start()
                    elif self._pif_fix_attempts == 2 and self.google_email and self.google_password:
                        # Level 2: Refresh Google account credentials
                        # Stale Google creds cause Finsky IntegrityException → BASIC only
                        pif_status = "degraded"
                        log.warning("PIF HEALTH: Fingerprint update didn't help (%.0f min stale) — "
                                    "attempting Google account refresh (attempt #%d)",
                                    token_age_min, self._pif_fix_attempts)
                        self._pif_reboot_cooldown = datetime.now()
                        threading.Thread(target=self._refresh_google_account, daemon=True).start()
                    else:
                        # Level 3+: Notify user, keep trying PIF update
                        pif_status = "critical"
                        log.error("PIF HEALTH: Still no fresh token after %d fix attempts (%.0f min stale) — NOTIFY USER",
                                  self._pif_fix_attempts, token_age_min)
                        self._pif_reboot_cooldown = datetime.now()
                        # Still try one more time, but notify the user too
                        threading.Thread(target=self._update_pif, daemon=True).start()
                elif token_age_min > 45:
                    pif_status = "cooldown"
                    log.info("PIF HEALTH: Token stale (%.0f min) but in reboot cooldown (attempt #%d)",
                             token_age_min, self._pif_fix_attempts)

            # Publish health status
            self.mqttc.publish(
                f"{MQTT_TOPIC_PREFIX}/pif_health",
                json.dumps({
                    "status": pif_status,
                    "last_token_age_min": round((datetime.now() - self._last_token_time).total_seconds() / 60, 1) if self._last_token_time else None,
                    "last_token_at": self._last_token_time.isoformat() if self._last_token_time else None,
                }),
                retain=True,
            )

            # Always publish current state
            self._publish_tokens()
            self._publish_pipeline_health()

    # ── Main ────────────────────────────────────────────────────────
    def run(self):
        # Handle SIGTERM gracefully (Docker sends this on container stop)
        def _handle_sigterm(signum, frame):
            log.info("Received SIGTERM — shutting down gracefully")
            self._running = False
        signal.signal(signal.SIGTERM, _handle_sigterm)

        self._setup_mqtt()

        # Ensure phone screen stays on while USB-connected (critical for ADB taps)
        try:
            subprocess.run(
                ["adb", "shell", "settings", "put", "global",
                 "stay_on_while_plugged_in", "3"],
                capture_output=True, timeout=5,
            )
            log.info("Set stay_on_while_plugged_in=3 (screen always on via USB)")
        except Exception:
            pass

        # Diagnostic: check ADB state before Frida
        try:
            adb_out = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=10)
            log.info("ADB DIAG: devices=%s", adb_out.stdout.strip().replace('\n', ' | '))
        except Exception as e:
            log.warning("ADB DIAG: adb devices failed: %s", e)

        frida_ok = False
        try:
            frida_ok = self._attach_frida_safe()
        except Exception as e:
            log.warning("Frida attach failed (phone unavailable?): %s", e)

        if not frida_ok:
            log.warning("Running WITHOUT Frida — MQTT commands available but no token capture")
        else:
            # Start keepalive thread only if Frida is connected
            t = threading.Thread(target=self._keepalive_loop_safe, daemon=True)
            t.start()

        # Check for device identity mismatch on startup and fix if needed.
        # Runs in background so it doesn't delay startup.
        def _startup_prop_check():
            try:
                time.sleep(10)  # let phone settle
                root = self._detect_root_method()
                log.info("STARTUP: Root method: %s", root)
                mismatch = self._check_prop_mismatch()
                if mismatch and mismatch.get("has_mismatch"):
                    log.info("STARTUP: Device identity mismatch detected — auto-running prop_unify")
                    self._run_prop_unify(persist=True)
                elif mismatch and not mismatch.get("has_mismatch"):
                    log.info("STARTUP: Device identity props unified — no action needed")
                else:
                    log.info("STARTUP: No PIF fingerprint config active — prop_unify not needed")
            except Exception as e:
                log.warning("STARTUP: prop_unify check failed: %s", e)
        threading.Thread(target=_startup_prop_check, daemon=True).start()

        log.info("=" * 60)
        log.info("VW Token Relay v%s running%s", RELAY_VERSION, " (NO FRIDA)" if not frida_ok else "")
        log.info("  MQTT: %s:%d", self.mqtt_host, self.mqtt_port)
        next_restart = self._next_planned_restart()
        log.info("  VW app restart: planned %s%s; when memory is tight: %s",
                 self._app_restart_plan(),
                 next_restart.strftime(" (next %a %Y-%m-%d %H:%M)") if next_restart else "",
                 "yes" if self._app_restart_on_low_memory else "no")
        log.info("  Topics:")
        log.info("    %s/tokens       — current token state (retained)", MQTT_TOPIC_PREFIX)
        log.info("    %s/status       — online/offline (retained)", MQTT_TOPIC_PREFIX)
        log.info("    %s/api_response — captured API responses", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/lock     — send vehicle_id to lock", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/unlock   — send vehicle_id to unlock", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/climate_start  — send vehicle_id to start climate", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/climate_stop   — send vehicle_id to stop climate", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/remote_start   — send vehicle_id for remote engine start (ICE)", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/remote_start_stop — send vehicle_id to stop remote start", MQTT_TOPIC_PREFIX)
        log.info("    %s/pif_health         — PI status: healthy/degraded/cooldown (retained)", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/update_pif     — refresh Play Integrity fingerprint", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/wake_app       — force app refresh", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/force_recovery — HA auto-recovery trigger", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/app_restart    — now: restart the VW app; status: read its memory", MQTT_TOPIC_PREFIX)
        log.info("    %s/app_memory         — the VW app's memory and restart plan (retained)", MQTT_TOPIC_PREFIX)
        log.info("    %s/pipeline_health    — overall pipeline status (retained)", MQTT_TOPIC_PREFIX)
        log.info("    %s/recovery_result    — force_recovery outcome", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/vehicle_status — send vehicle_id", MQTT_TOPIC_PREFIX)
        log.info("    %s/cmd/prop_unify     — unify system props with PIF identity", MQTT_TOPIC_PREFIX)
        log.info("    %s/prop_unify         — prop unification status (retained)", MQTT_TOPIC_PREFIX)
        log.info("=" * 60)

        try:
            while self._running:
                time.sleep(1)
        except KeyboardInterrupt:
            log.info("Shutting down (KeyboardInterrupt)...")
        except SystemExit as e:
            log.info("Shutting down (SystemExit code=%s)...", e.code)
        except Exception as e:
            log.error("Main loop crashed: %s", e, exc_info=True)
        finally:
            self._running = False
            log.info("Relay main loop exited — cleaning up")

        if self.mqttc:
            self.mqttc.publish(f"{MQTT_TOPIC_PREFIX}/status", "offline", retain=True)
            self.mqttc.disconnect()
def main():
    p = argparse.ArgumentParser(description="VW myVW Token Relay")
    p.add_argument("--mqtt-host", required=True, help="MQTT broker IP (e.g. your HA IP)")
    p.add_argument("--mqtt-port", type=int, default=1883)
    p.add_argument("--mqtt-user", default=None)
    p.add_argument("--mqtt-pass", default=None)
    p.add_argument("--vw-email", default=os.environ.get("VW_EMAIL"),
                   help="VW account email (or VW_EMAIL env var)")
    p.add_argument("--vw-password", default=os.environ.get("VW_PASSWORD"),
                   help="VW account password (or VW_PASSWORD env var)")
    p.add_argument("--vw-spin", default=os.environ.get("VW_SPIN"),
                   help="VW S-PIN (or VW_SPIN env var)")
    p.add_argument("--google-email", default=os.environ.get("GOOGLE_EMAIL"),
                   help="Google account email for PI credential refresh (or GOOGLE_EMAIL env var)")
    p.add_argument("--google-password", default=os.environ.get("GOOGLE_PASSWORD"),
                   help="Google account password (or GOOGLE_PASSWORD env var)")
    args = p.parse_args()
    redact_log(args.vw_password, args.google_password, args.mqtt_pass)

    VWTokenRelay(
        mqtt_host=args.mqtt_host,
        mqtt_port=args.mqtt_port,
        mqtt_user=args.mqtt_user,
        mqtt_pass=args.mqtt_pass,
        vw_email=args.vw_email,
        vw_password=args.vw_password,
        vw_spin=args.vw_spin,
        google_email=args.google_email,
        google_password=args.google_password,
    ).run()
if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        log.info("Process exiting (code=%s)", e.code)
        sys.exit(e.code)
    except Exception as e:
        log.error("FATAL unhandled exception: %s", e, exc_info=True)
        sys.exit(1)


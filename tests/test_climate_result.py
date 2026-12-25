"""Climate commands publish one final result, and retries are real retries.

Home Assistant scripts wait on vw/<vid8>/climate.  The relay used to publish
"pending" and every in-progress poll there too, which ended those waits within
seconds: a three-attempt retry finished in about a minute and reported failure
while the command was still running.
"""
import ast
import json
import types
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
VID = "702b3cc5-1ddd-3543-a5a3-19afe6b299fe"
FINAL = "vw/702b3cc5/climate"
PROGRESS = "vw/702b3cc5/climate/progress"
METHODS = ("_api_climate", "_poll_climate_result")


def _poll(status, outcome=""):
    return json.dumps({"data": {"responseStatusString": status,
                                "responseOutcomeString": outcome}}), None


def _relay(polls, post=None, clock=None):
    """polls: results returned by successive status polls (repeats the last)."""
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    fns = [n for n in ast.walk(tree)
           if isinstance(n, ast.FunctionDef) and n.name in METHODS]
    assert {f.name for f in fns} == set(METHODS)
    now = clock or [1000.0]
    ns = {"json": json, "MQTT_TOPIC_PREFIX": "vw", "BASE_URL": "https://example.invalid",
          "time": types.SimpleNamespace(sleep=lambda s: None, time=lambda: now[0]),
          "log": types.SimpleNamespace(info=lambda *a: None, warning=lambda *a: None,
                                       error=lambda *a: None)}
    exec(compile(ast.Module(body=fns, type_ignores=[]), str(SRC), "exec"), ns)
    published, requests, remaining = [], [], list(polls)

    def api(method, url, body=None, bearer_token=None):
        requests.append((method, url))
        if method == "POST":
            return post or (json.dumps({"data": {"correlationId": "corr-1"}}), None)
        return remaining.pop(0) if len(remaining) > 1 else remaining[0]

    relay = types.SimpleNamespace(
        _climate_last_sent={}, _climate_cooldown=300,
        _CLIMATE_FINAL_STATUSES=("ACKNOWLEDGED", "COMPLETED"),
        _CLIMATE_OK_OUTCOMES=("SUCCESS", "ACCEPTED"),
        _resolve_vehicle_id=lambda v: v,
        _get_spin_token=lambda vid, tsp="WCT": ("spin-token", None),
        _api_request_with_token=api,
        mqttc=types.SimpleNamespace(
            publish=lambda topic, payload=None, **kw: published.append((topic, payload))))
    for name in METHODS:
        setattr(relay, name, types.MethodType(ns[name], relay))
    return relay, published, requests, now


def _on(published, topic):
    return [json.loads(p) for t, p in published if t == topic]


def _posts(requests):
    return [r for r in requests if r[0] == "POST"]


class FinalResultTests(unittest.TestCase):
    def test_only_the_final_status_reaches_the_result_topic(self):
        # What VW actually returns for a started climate: empty polls, then
        # COMPLETED / SUCCESS.
        relay, published, _, _ = _relay([_poll(""), _poll(""), _poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        final = _on(published, FINAL)
        self.assertEqual(len(final), 1)
        self.assertEqual((final[0]["status"], final[0]["outcome"]), ("COMPLETED", "SUCCESS"))
        self.assertEqual([m["status"] for m in _on(published, PROGRESS)], ["pending", "", ""])

    def test_no_answer_publishes_one_timeout(self):
        relay, published, _, _ = _relay([_poll("")])
        relay._api_climate(VID, start=True)
        final = _on(published, FINAL)
        self.assertEqual([m["status"] for m in final], ["TIMEOUT"])
        self.assertEqual(final[0]["correlationId"], "corr-1")

    def test_failed_polls_do_not_end_the_polling(self):
        relay, published, _, _ = _relay(
            [(None, {"code": 404}), (None, {"code": 500}), _poll("ACKNOWLEDGED", "ACCEPTED")])
        relay._api_climate(VID, start=True)
        self.assertEqual([m["status"] for m in _on(published, FINAL)], ["ACKNOWLEDGED"])

    def test_result_helper_reports_whether_the_car_took_it(self):
        relay, *_ = _relay([_poll("COMPLETED", "SUCCESS")])
        self.assertTrue(relay._poll_climate_result(VID, "start", "c", "tok"))
        relay, *_ = _relay([_poll("ACKNOWLEDGED", "ACCEPTED")])
        self.assertTrue(relay._poll_climate_result(VID, "start", "c", "tok"))
        relay, *_ = _relay([_poll("COMPLETED", "FAILED")])
        self.assertFalse(relay._poll_climate_result(VID, "start", "c", "tok"))
        relay, *_ = _relay([_poll("")])
        self.assertFalse(relay._poll_climate_result(VID, "start", "c", "tok"))


class CooldownTests(unittest.TestCase):
    def test_duplicate_start_after_success_is_ignored(self):
        relay, published, requests, _ = _relay([_poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 1)
        self.assertEqual(json.loads(published[-1][1])["error"], "climate_cooldown")
        self.assertEqual(len(_on(published, FINAL)), 1)  # the duplicate adds nothing

    def test_stop_is_not_blocked_by_a_recent_start(self):
        relay, _, requests, _ = _relay([_poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=False)
        self.assertEqual([u.rsplit("/", 1)[1] for _, u in _posts(requests)], ["start", "stop"])

    def test_retry_after_a_timeout_is_sent(self):
        relay, _, requests, _ = _relay([_poll("")])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 2)

    def test_retry_after_a_rejected_command_is_sent(self):
        relay, _, requests, _ = _relay([_poll("COMPLETED", "FAILED")])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 2)

    def test_duplicate_while_the_first_is_still_polling_is_ignored(self):
        relay, published, requests, _ = _relay([_poll("")])
        real_poll = relay._poll_climate_result

        def poll_with_duplicate(*a, **kw):
            relay._api_climate(VID, start=True)      # arrives mid-poll
            return real_poll(*a, **kw)

        relay._poll_climate_result = poll_with_duplicate
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 1)

    def test_vw_busy_response_starts_the_cooldown(self):
        busy = (None, {"code": 403, "body": "EV_THRESHOLD_EXCEEDED"})
        relay, _, requests, _ = _relay([_poll("")], post=busy)
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 1)

    def test_cooldown_expires(self):
        relay, _, requests, now = _relay([_poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        now[0] += 301
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 2)


if __name__ == "__main__":
    unittest.main()

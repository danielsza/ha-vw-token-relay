"""Climate commands: one final result each, and VW being busy is not a failure.

Home Assistant scripts wait on vw/<vid8>/climate.

* The relay used to publish "pending" and every in-progress poll there too,
  which ended those waits within seconds: a three-attempt retry finished in
  about a minute and reported failure while the command was still running.
* VW answers 403 EV_THRESHOLD_EXCEEDED while it is still processing another
  request for the car.  A script that set the temperature and then started the
  climate 45 s later got that answer, the relay blocked climate starts for its
  5-minute cooldown, and the script's two retries (150 s and 298 s later) were
  dropped inside it: the temperature changed and the climate never started.
"""
import ast
import json
import threading
import types
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "vw-token-relay/rootfs/opt/vw_token_relay.py"
VID = "702b3cc5-1ddd-3543-a5a3-19afe6b299fe"
FINAL = "vw/702b3cc5/climate"
PROGRESS = "vw/702b3cc5/climate/progress"
ERROR = "vw/error"
METHODS = ("_api_climate", "_send_climate_command", "_poll_climate_result", "_climate_final")

ACCEPTED = (json.dumps({"data": {"correlationId": "corr-1"}}), None)
BUSY = (None, {"code": 403, "body": '{"error":{"errorCode":"EV_THRESHOLD_EXCEEDED"}}'})


def _poll(status, outcome=""):
    return json.dumps({"data": {"responseStatusString": status,
                                "responseOutcomeString": outcome}}), None


def _relay(polls, posts=None, spin=None):
    """A relay whose VW answers come from lists instead of the network.

    polls: results of successive status polls (the last one repeats).
    posts: results of successive POSTs (the last one repeats); accepted by default.
    spin:  results of successive SPIN token requests (the last one repeats).
    Sleeping advances the clock in `now` instead of waiting.
    """
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    fns = [n for n in ast.walk(tree)
           if isinstance(n, ast.FunctionDef) and n.name in METHODS]
    assert {f.name for f in fns} == set(METHODS)
    now = [1000.0]

    def sleep(seconds):
        now[0] += seconds

    ns = {"json": json, "MQTT_TOPIC_PREFIX": "vw", "BASE_URL": "https://example.invalid",
          "time": types.SimpleNamespace(sleep=sleep, time=lambda: now[0]),
          "log": types.SimpleNamespace(info=lambda *a: None, warning=lambda *a: None,
                                       error=lambda *a: None)}
    exec(compile(ast.Module(body=fns, type_ignores=[]), str(SRC), "exec"), ns)
    published, requests = [], []
    poll_results = list(polls)
    post_results = list(posts or [ACCEPTED])
    spin_results = list(spin or [("spin-token", None)])
    spin_calls = []

    def take(results):
        return results.pop(0) if len(results) > 1 else results[0]

    def api(method, url, body=None, bearer_token=None):
        requests.append((method, url, now[0], bearer_token))
        return take(post_results) if method == "POST" else take(poll_results)

    def get_spin_token(vid, tsp="WCT"):
        spin_calls.append(tsp)
        return take(spin_results)

    relay = types.SimpleNamespace(
        _climate_last_sent={}, _climate_cooldown=300, _climate_last_result={},
        _climate_in_flight=set(), _climate_lock=threading.Lock(),
        _CLIMATE_BUSY_RETRY_INTERVAL=20, _CLIMATE_BUSY_RETRY_BUDGET=300,
        _CLIMATE_FINAL_STATUSES=("ACKNOWLEDGED", "COMPLETED"),
        _CLIMATE_OK_OUTCOMES=("SUCCESS", "ACCEPTED"),
        _resolve_vehicle_id=lambda v: v,
        _get_spin_token=get_spin_token,
        _api_request_with_token=api,
        mqttc=types.SimpleNamespace(
            publish=lambda topic, payload=None, **kw: published.append((topic, payload))))
    for name in METHODS:
        setattr(relay, name, types.MethodType(ns[name], relay))
    relay.spin_calls = spin_calls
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

    def test_every_final_message_says_whether_the_car_took_it(self):
        for polls, expected in (([_poll("COMPLETED", "SUCCESS")], True),
                                ([_poll("ACKNOWLEDGED", "ACCEPTED")], True),
                                ([_poll("COMPLETED", "FAILED")], False),
                                ([_poll("")], False)):
            relay, published, _, _ = _relay(polls)
            relay._api_climate(VID, start=True)
            final = _on(published, FINAL)
            self.assertEqual(len(final), 1)
            self.assertIs(final[0]["ok"], expected)
            self.assertEqual(final[0]["action"], "start")

    def test_a_command_that_never_went_out_still_gets_a_final_message(self):
        relay, published, requests, _ = _relay([_poll("")], posts=[(None, {"code": 500, "body": "oops"})])
        relay._api_climate(VID, start=True)
        final = _on(published, FINAL)
        self.assertEqual([(m["status"], m["outcome"], m["ok"]) for m in final], [("FAILED", "HTTP_500", False)])
        self.assertEqual(len(_posts(requests)), 1)
        self.assertEqual(_on(published, ERROR)[-1]["error"], "climate_500")

    def test_failed_spin_gets_a_final_message(self):
        relay, published, requests, _ = _relay([_poll("")], spin=[(None, {"error": "no_spin"})])
        relay._api_climate(VID, start=True)
        self.assertEqual([(m["status"], m["outcome"], m["ok"]) for m in _on(published, FINAL)],
                         [("FAILED", "SPIN_FAILED", False)])
        self.assertEqual(_posts(requests), [])
        # vw/error keeps carrying the SPIN error itself, as before
        self.assertEqual((_on(published, ERROR)[-1]["error"], _on(published, ERROR)[-1]["action"]),
                         ("no_spin", "start"))

    def test_accepted_without_a_correlation_id_is_reported_as_sent(self):
        relay, published, _, _ = _relay([_poll("")], posts=[(json.dumps({"data": {}}), None)])
        relay._api_climate(VID, start=True)
        self.assertEqual([(m["status"], m["ok"]) for m in _on(published, FINAL)], [("SENT", None)])

    def test_a_crash_while_sending_still_ends_with_a_final_message(self):
        relay, published, _, _ = _relay([_poll("")])

        def boom(*a, **kw):
            raise RuntimeError("socket closed")

        relay._api_request_with_token = boom
        relay._api_climate(VID, start=True)
        self.assertEqual([(m["status"], m["outcome"], m["ok"]) for m in _on(published, FINAL)],
                         [("FAILED", "EXCEPTION", False)])
        self.assertEqual(relay._climate_in_flight, set())


class BusyTests(unittest.TestCase):
    """VW is still processing another request for the car (EV_THRESHOLD_EXCEEDED)."""

    def test_start_is_offered_again_until_vw_takes_it(self):
        # The temperature change needs another minute: three refusals, then yes.
        relay, published, requests, now = _relay(
            [_poll("COMPLETED", "SUCCESS")], posts=[BUSY, BUSY, BUSY, ACCEPTED])
        relay._api_climate(VID, start=True)
        posts = _posts(requests)
        self.assertEqual([t - 1000.0 for _, _, t, _ in posts], [0, 20, 40, 60])
        final = _on(published, FINAL)
        self.assertEqual([(m["status"], m["outcome"], m["ok"]) for m in final],
                         [("COMPLETED", "SUCCESS", True)])
        waiting = [m for m in _on(published, PROGRESS) if m["status"] == "waiting"]
        self.assertEqual([m["waited"] for m in waiting], [0, 20, 40])
        self.assertEqual(len(relay.spin_calls), 1)     # one SPIN token for all attempts

    def test_the_run_that_failed_on_2026_12_25(self):
        # Script: temperature change, start 45 s later, retries 150 s and 300 s
        # after that.  VW was busy with the temperature change for the first
        # start.  The retries must not be what decides whether the car heats.
        relay, published, requests, now = _relay(
            [_poll(""), _poll("COMPLETED", "SUCCESS")], posts=[BUSY, BUSY, BUSY, BUSY, ACCEPTED])
        relay._api_climate(VID, start=True)            # script attempt 1
        took = [m for m in _on(published, FINAL) if m["status"] == "COMPLETED"]
        self.assertEqual(len(took), 1)
        self.assertLess(now[0] - 1000.0, 150)          # running before the script's 2nd attempt
        now[0] = 1150.0
        relay._api_climate(VID, start=True)            # script attempt 2: already running
        self.assertEqual(len(_posts(requests)), 5)     # nothing more was sent to VW
        last = _on(published, FINAL)[-1]
        self.assertEqual((last["status"], last["outcome"], last["ok"]), ("SKIPPED", "DUPLICATE", True))

    def test_gives_up_when_vw_stays_busy_and_says_so(self):
        relay, published, requests, now = _relay([_poll("")], posts=[BUSY])
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 16)    # every 20 s from 0 s to 300 s
        self.assertEqual(now[0] - 1000.0, 300)
        final = _on(published, FINAL)
        self.assertEqual([(m["status"], m["outcome"], m["ok"]) for m in final],
                         [("REJECTED", "EV_THRESHOLD_EXCEEDED", False)])
        self.assertEqual(_on(published, ERROR)[-1]["error"], "climate_403")

    def test_a_busy_vw_does_not_block_the_next_command(self):
        relay, _, requests, now = _relay([_poll("COMPLETED", "SUCCESS")], posts=[BUSY] * 16 + [ACCEPTED])
        relay._api_climate(VID, start=True)            # gives up after 16 attempts
        relay._api_climate(VID, start=True)            # sent at once, no cooldown
        self.assertEqual(len(_posts(requests)), 17)

    def test_duplicate_while_waiting_for_vw_is_dropped_without_a_final_message(self):
        relay, published, requests, now = _relay(
            [_poll("COMPLETED", "SUCCESS")], posts=[BUSY, BUSY, ACCEPTED])
        fake_sleep = relay._api_climate.__func__.__globals__["time"].sleep
        duplicates = []

        def sleep_with_duplicate(seconds):
            if not duplicates:                         # arrives during the first wait
                duplicates.append(True)
                relay._api_climate(VID, start=True)
            fake_sleep(seconds)

        relay._api_climate.__func__.__globals__["time"].sleep = sleep_with_duplicate
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 3)
        self.assertEqual([m["status"] for m in _on(published, FINAL)], ["COMPLETED"])
        self.assertIn("climate_in_progress", [m["error"] for m in _on(published, ERROR)])

    def test_stop_waits_for_a_start_that_is_still_being_processed(self):
        relay, published, requests, _ = _relay(
            [_poll("COMPLETED", "SUCCESS")], posts=[ACCEPTED, BUSY, ACCEPTED])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=False)
        self.assertEqual([u.rsplit("/", 1)[1] for _, u, _, _ in _posts(requests)], ["start", "stop", "stop"])
        self.assertEqual([(m["action"], m["ok"]) for m in _on(published, FINAL)], [("start", True), ("stop", True)])

    def test_expired_spin_token_is_renewed_once(self):
        unauthorized = (None, {"code": 401, "body": "token expired"})
        relay, published, requests, _ = _relay(
            [_poll("COMPLETED", "SUCCESS")], posts=[BUSY, unauthorized, ACCEPTED],
            spin=[("old-token", None), ("new-token", None)])
        relay._api_climate(VID, start=True)
        self.assertEqual([tok for _, _, _, tok in _posts(requests)], ["old-token", "old-token", "new-token"])
        self.assertEqual([m["ok"] for m in _on(published, FINAL)], [True])

        relay, published, requests, _ = _relay([_poll("")], posts=[unauthorized])
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 2)     # the renewed token is tried once
        self.assertEqual([(m["status"], m["outcome"]) for m in _on(published, FINAL)], [("FAILED", "HTTP_401")])


class CooldownTests(unittest.TestCase):
    def test_duplicate_start_after_success_is_not_sent_again(self):
        relay, published, requests, _ = _relay([_poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 1)
        self.assertEqual(_on(published, ERROR)[-1]["error"], "climate_cooldown")
        # The caller is told the car already took it instead of being left waiting.
        final = _on(published, FINAL)
        self.assertEqual([m["status"] for m in final], ["COMPLETED", "SKIPPED"])
        self.assertEqual((final[1]["outcome"], final[1]["ok"], final[1]["previous_outcome"]),
                         ("DUPLICATE", True, "SUCCESS"))

    def test_stop_is_not_blocked_by_a_recent_start(self):
        relay, _, requests, _ = _relay([_poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=False)
        self.assertEqual([u.rsplit("/", 1)[1] for _, u, _, _ in _posts(requests)], ["start", "stop"])

    def test_start_after_a_stop_is_sent_again(self):
        relay, _, requests, _ = _relay([_poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        relay._api_climate(VID, start=False)
        relay._api_climate(VID, start=True)            # still inside the first start's cooldown
        self.assertEqual([u.rsplit("/", 1)[1] for _, u, _, _ in _posts(requests)], ["start", "stop", "start"])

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
        self.assertEqual([m["status"] for m in _on(published, FINAL)], ["TIMEOUT"])

    def test_cooldown_expires(self):
        relay, _, requests, now = _relay([_poll("COMPLETED", "SUCCESS")])
        relay._api_climate(VID, start=True)
        now[0] += 301
        relay._api_climate(VID, start=True)
        self.assertEqual(len(_posts(requests)), 2)

    def test_nothing_is_left_in_flight(self):
        for polls, posts in (([_poll("COMPLETED", "SUCCESS")], None), ([_poll("")], None),
                             ([_poll("")], [BUSY]), ([_poll("")], [(None, {"code": 500})])):
            relay, *_ = _relay(polls, posts=posts)
            relay._api_climate(VID, start=True)
            self.assertEqual(relay._climate_in_flight, set())


if __name__ == "__main__":
    unittest.main()

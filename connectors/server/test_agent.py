"""Tests for the server agent: python3 connectors/server/test_agent.py

No framework, so they run wherever the agent does. The vectors are the ones
the TypeScript and PHP connectors are tested with.
"""

import importlib.util
import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("agent", os.path.join(HERE, "sitewarden-agent.py"))
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


def vectors(name):
    path = os.path.join(HERE, "../../packages/shared/test/vectors", name + ".json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class SharedRules(unittest.TestCase):
    """The same answers as every other connector."""

    def test_redaction(self):
        for query, expected in vectors("redact")["cases"]:
            with self.subTest(query=query):
                self.assertEqual(agent.redact_query(query), expected)
                self.assertEqual(agent.redact_query(expected), expected)

    def test_whose_request(self):
        for case in vectors("client-ip")["cases"]:
            with self.subTest(case["why"]):
                got = agent.visitor(case["remote"], case["headers"].get)
                self.assertEqual(got, (case["ip"], case["cloudflare"]))

    def test_connection_codes(self):
        codes = vectors("connection-code")
        for case in codes["valid"] + [codes["tokenIgnored"]]:
            c = case["connection"]
            expected = {
                "endpoint": c["endpoint"],
                "site_key": c["siteKey"],
                "secret_key": c["secretKey"],
                "verify_token": c.get("verifyToken", ""),
            }
            code = case["code"]
            self.assertEqual(agent.read_code(" %s\n%s" % (code[:30], code[30:])), expected)
        for case in codes["invalid"]:
            with self.subTest(case["why"]):
                self.assertIsNone(agent.read_code(case["code"]))

    def test_signing(self):
        for case in vectors("signing")["cases"]:
            site = {"site_key": case["siteKey"], "secret_key": case["secretKey"]}
            headers = agent.signed_headers(site, case["body"].encode("utf-8"), case["timestamp"])
            self.assertEqual(headers["X-Signature"], case["signature"])
            self.assertEqual(headers["X-Timestamp"], str(case["timestamp"]))

    def test_what_is_sent_whole(self):
        for case in vectors("folding")["cases"]:
            with self.subTest(case["why"]):
                self.assertEqual(agent.needs_detail(case["event"]), case["detail"])


NOW = "24/Dec/2026:06:52:16 +0000"
NOW_MS = 1798095136000
UA = "Mozilla/5.0 (X11)"


def line(request="GET / HTTP/1.1", ip="203.0.113.5", status=200, when=NOW, ua=UA, end="", start=""):
    return '%s%s - - [%s] "%s" %d 512 "-" "%s"%s' % (start, ip, when, request, status, ua, end)


class Logs(unittest.TestCase):
    def test_combined(self):
        e = agent.parse_line(line("GET /shop?q=shoes&token=abc HTTP/1.1") + "\n")
        self.assertEqual(
            e,
            {
                "type": "request",
                "ts": NOW_MS,
                "ip": "203.0.113.5",
                "method": "GET",
                "path": "/shop",
                "query": "q=shoes&token=[REDACTED]",
                "status": 200,
                "ua": UA,
                "bytes": 512,
            },
        )

    def test_time_zones(self):
        for when in ("24/Dec/2026:08:52:16 +0200", "24/Dec/2026:01:22:16 -0530"):
            self.assertEqual(agent.parse_line(line(when=when))["ts"], NOW_MS)
        self.assertIsNone(agent.parse_line(line(when="99/Foo/2026:08:52:16 +0200")))
        self.assertIsNone(agent.parse_line(line(when="31/Feb/2026:08:52:16 +0200")))

    def test_attacks_arrive_as_they_were_sent(self):
        nginx = agent.parse_line(line(r"GET /?id=1\x22%20or%201=1&n=\x5C\xC3\xA9 HTTP/1.1"))
        self.assertEqual(nginx["query"], 'id=1"%20or%201=1&n=\\é')
        apache = agent.parse_line(line(r"GET /?a=\"<script> HTTP/1.1"))
        self.assertEqual(apache["query"], 'a="<script>')
        spaces = agent.parse_line(line("GET /a b.php?x=1 HTTP/1.1"))
        self.assertEqual((spaces["path"], spaces["query"]), ("/a b.php", "x=1"))
        whole = agent.parse_line(line("GET http://example.com/../etc/passwd HTTP/1.1"))
        self.assertEqual(whole["path"], "/../etc/passwd")

    def test_things_that_are_not_http(self):
        for request in (r"\x16\x03\x01\x02\x00\x01", "", "-", "hello"):
            e = agent.parse_line(line(request, status=400))
            self.assertEqual((e["method"], e["path"], e["status"]), ("INVALID", "/", 400))

    def test_other_layouts(self):
        common = '203.0.113.5 - jane [%s] "GET /a HTTP/1.1" 304 -' % NOW
        e = agent.parse_line(common)
        self.assertEqual((e["path"], e["bytes"], e["ua"]), ("/a", 0, ""))
        named = agent.parse_line('203.0.113.5 - Jane Doe [%s] "GET /a HTTP/1.1" 200 5' % NOW)
        self.assertEqual(named["path"], "/a")
        v6 = agent.parse_line(line(ip="2001:db8::1", end=' 0.005 "upstream"'))
        self.assertEqual(v6["ip"], "2001:db8::1")
        for junk in ("", "hello world", "[error] something", "{not json", '{"a": 1}', "[]"):
            self.assertIsNone(agent.parse_line(junk))

    def test_several_websites_in_one_log(self):
        shop = line(start="www.shop.example:443 ")
        self.assertEqual(agent.parse_line(shop, host="shop.example")["path"], "/")
        self.assertIs(agent.parse_line(shop, host="other.example"), False)
        self.assertEqual(agent.parse_line(shop, host="website")["path"], "/")

    def test_behind_a_proxy(self):
        def ip(address, forwarded):
            return agent.parse_line(line(ip=address, end=' "%s"' % forwarded))["ip"]

        self.assertEqual(ip("127.0.0.1", "203.0.113.9"), "203.0.113.9")
        self.assertEqual(ip("127.0.0.1", "8.8.8.8, 203.0.113.9"), "203.0.113.9")
        self.assertEqual(ip("203.0.113.5", "8.8.8.8"), "203.0.113.5")
        self.assertEqual(ip("104.16.0.9", "8.8.8.8, 203.0.113.9"), "203.0.113.9")
        # Only Cloudflare's own address is known: say so, never blame it.
        self.assertEqual(ip("104.16.0.9", "-"), "unknown")

    def test_caddy(self):
        entry = {
            "ts": NOW_MS / 1000,
            "request": {
                "remote_ip": "203.0.113.5",
                "method": "POST",
                "uri": "/login?next=/x",
                "headers": {"User-Agent": [UA]},
            },
            "duration": 0.0123,
            "size": 99,
            "status": 401,
        }
        e = agent.parse_line(json.dumps(entry), frozenset(["/login"]))
        self.assertEqual((e["ts"], e["path"], e["status"]), (NOW_MS, "/login", 401))
        self.assertEqual((e["ua"], e["durationMs"], e["loginPage"]), (UA, 12.3, True))
        entry["ts"] = "2026-12-24T06:52:16.123Z"
        self.assertEqual(agent.parse_line(json.dumps(entry))["ts"], NOW_MS)

    def test_login_pages(self):
        logins = frozenset(["/enter"])
        self.assertTrue(agent.parse_line(line("POST /Enter/ HTTP/1.1"), logins)["loginPage"])
        self.assertNotIn("loginPage", agent.parse_line(line("POST /entered HTTP/1.1"), logins))

    def test_hostile_lines_are_quick(self):
        start = time.time()
        for junk in ('"', "\\", ' ["', "a@", "[" * 25 + '] "', "1 ", "%40a."):
            agent.parse_line(line("GET /?" + junk * 20000 + " HTTP/1.1"))
            agent.parse_line("1.2.3.4 - " + junk * 20000)
        self.assertLess(time.time() - start, 3)


class Folding(unittest.TestCase):
    def test_visits_become_counts_and_attacks_stay_whole(self):
        events = [
            agent.parse_line(line(when="24/Dec/2026:06:5%d:00 +0000" % m)) for m in range(5)
        ] + [agent.parse_line(line("GET /?id=1' HTTP/1.1"))] * 2
        out = agent.fold(events)
        self.assertEqual(len(out), 3)
        self.assertEqual((out[0]["count"], out[0]["spanMs"]), (5, 240000))
        again = agent.fold([out[0], dict(out[0])])
        self.assertEqual((len(again), again[0]["count"], again[0]["spanMs"]), (1, 10, 240000))

    def test_batches_fit_what_the_service_takes(self):
        small = [agent.parse_line(line("GET /%d' HTTP/1.1" % i)) for i in range(250)]
        self.assertEqual([len(b) for b in agent.batches(small)], [100, 100, 50])
        big = [agent.parse_line(line("GET /%s HTTP/1.1" % ("x" * 5000)))] * 200
        for batch in agent.batches(big):
            self.assertLess(len(json.dumps({"events": batch})), 256 * 1024)


class Following(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "access.log")

    def tearDown(self):
        self.dir.cleanup()

    def follow(self, saved=None):
        t = agent.Tail(self.path, saved)
        self.addCleanup(t.close)
        return t

    def write(self, text, mode="a"):
        with open(self.path, mode, encoding="utf-8") as f:
            f.write(text)

    def test_new_lines_only_and_only_whole_ones(self):
        self.write("old\n")
        t = self.follow()
        self.assertEqual(t.lines(), [])
        self.write("one\ntw")
        self.assertEqual(t.lines(), ["one"])
        self.write("o\n")
        self.assertEqual(t.lines(), ["two"])

    def test_rotation_loses_nothing(self):
        self.write("")
        t = self.follow()
        self.write("before\n")
        os.rename(self.path, self.path + ".1")
        with open(self.path + ".1", "a", encoding="utf-8") as f:
            f.write("late\n")
        self.write("after\n")
        self.assertEqual(t.lines(), ["before", "late", "after"])

    def test_emptied_in_place(self):
        self.write("x" * 100 + "\n")
        t = self.follow()
        self.write("", "w")
        self.write("fresh\n")
        self.assertEqual(t.lines(), ["fresh"])

    def test_carries_on_after_a_restart(self):
        self.write("a\n")
        t = self.follow()
        self.write("b\npart")
        self.assertEqual(t.lines(), ["b"])
        self.write("ial\nc\n")
        again = self.follow(t.position())
        self.assertEqual(again.lines(), ["partial", "c"])

    def test_a_log_that_appears_later(self):
        t = self.follow()
        self.assertEqual(t.lines(), [])
        self.write("first\n")
        self.assertEqual(t.lines(), ["first"])

    def test_an_endless_line_and_broken_text(self):
        self.write("")
        t = self.follow()
        with open(self.path, "ab") as f:
            f.write(b"y" * 300000 + b"\n\xff\xfeok\n")
        lines = t.lines()
        self.assertTrue(lines[-1].endswith("ok"))
        self.assertLess(max(map(len, lines)), 200000)


SITE = {
    "endpoint": "http://127.0.0.1:1",
    "site_key": "pk_live_" + "0" * 24,
    "secret_key": "sk_live_" + "x" * 40,
    "verify_token": "0123456789abcdef",
}


class Delivering(unittest.TestCase):
    def watcher(self, results):
        w = agent.Watcher("shop.example", {"site": SITE, "logs": [], "logins": frozenset()}, {})
        sent = []

        def send(events):
            sent.append(events)
            return results.pop(0) if results else (True, "")

        w.service.send = send
        return w, sent

    def give(self, w, *requests):
        for r in requests:
            e = agent.parse_line(line(r))
            w.waiting.append(e)
            w.urgent = w.urgent or agent.is_urgent(e)

    def test_visits_wait_a_minute_and_attacks_do_not(self):
        w, sent = self.watcher([])
        self.give(w, "GET / HTTP/1.1")
        self.assertTrue(w.deliver(1000))
        self.give(w, "GET /a HTTP/1.1", "GET /a HTTP/1.1")
        self.assertFalse(w.deliver(1030))
        self.give(w, "GET /?q=<script> HTTP/1.1")
        self.assertTrue(w.deliver(1030))
        self.assertEqual([len(b) for b in sent], [1, 2])
        self.assertEqual(w.saved()["sent"], 3)

    def test_nothing_is_lost_while_the_service_is_down(self):
        w, sent = self.watcher([(False, "unreachable: x"), (False, "unreachable: x")])
        with mock.patch.object(agent, "log") as said:
            self.give(w, "GET /?q=' HTTP/1.1")
            self.assertTrue(w.deliver(1000))
            self.assertFalse(w.deliver(1010))
            self.assertTrue(w.deliver(1016))
            self.assertFalse(w.deliver(1040))
            self.assertTrue(w.deliver(1047))
        self.assertEqual(len(sent), 3)
        self.assertEqual(w.saved()["waiting"], 0)
        # One message when it stops working and one when it works again.
        self.assertEqual(said.call_count, 2)

    def test_what_the_service_can_never_read_is_not_sent_for_ever(self):
        w, sent = self.watcher([(True, "invalid")])
        self.give(w, "GET /?q=' HTTP/1.1")
        w.deliver(1000)
        self.assertEqual(w.saved()["waiting"], 0)

    def test_an_unreachable_service_is_an_answer_not_a_crash(self):
        done, error = agent.Service(SITE).send([agent.parse_line(line())])
        self.assertFalse(done)
        self.assertTrue(error.startswith("unreachable"))
        self.assertIn("keeps trying", agent.explain(error))


class Settings(unittest.TestCase):
    def test_reading_them(self):
        code = vectors("connection-code")["valid"][0]["code"]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "agent.conf")

            def load(text):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                return agent.load(path)

            sites = load(
                "[shop.example]\ncode = %s\nlogs = /a.log\n    /b.log\nlogin_paths = /Enter/, /x\n"
                % code
            )
            self.assertEqual(sites["shop.example"]["logs"], ["/a.log", "/b.log"])
            self.assertEqual(sites["shop.example"]["logins"], frozenset(["/enter", "/x"]))
            for bad in ("", "[a]\ncode = sw1.x\nlogs = /a", "[a]\ncode = %s" % code, "nonsense"):
                with self.subTest(bad), self.assertRaises(agent.Problem):
                    load(bad)
            with self.assertRaises(agent.Problem):
                agent.load(os.path.join(d, "missing.conf"))
            env = {"SITEWARDEN_CODE": code, "SITEWARDEN_LOGS": "/c.log"}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(agent.load("/nowhere")["website"]["logs"], ["/c.log"])

    def test_the_settings_file_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "agent.conf")
            agent.write_private(path, "secret")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_checking_a_log_before_installing(self):
        options = {"site": SITE, "logins": frozenset()}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "access.log")

            def verdict(text):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                out = io.StringIO()
                with redirect_stdout(out):
                    ok = agent.check_logs("shop.example", dict(options, logs=[path]))
                return ok, out.getvalue()

            self.assertEqual(verdict(line() + "\n")[0], True)
            self.assertIn("empty so far", verdict("")[1])
            ok, said = verdict("not an access log\n" * 5)
            self.assertFalse(ok)
            self.assertIn("combined", said)
            ok, said = verdict((line(ip="104.16.0.9") + "\n") * 3)
            self.assertIn("Cloudflare's addresses", said)
            with redirect_stdout(io.StringIO()):
                self.assertFalse(agent.check_logs("x", dict(options, logs=["/missing.log"])))


if __name__ == "__main__":
    unittest.main()

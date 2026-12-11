import json
import re
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from wallgate.minefield import Minefield, NOTICE  # noqa: E402
import simulate_minefield  # noqa: E402


class TestMinefield(unittest.TestCase):
    def setUp(self):
        self.mf = Minefield(secret=b"k" * 32, clock=lambda: 1_000_000.0)

    def test_robots_lists_every_decoy(self):
        robots = self.mf.robots_txt()
        for p in self.mf.decoys:
            self.assertTrue(any(p.startswith(l.split(": ")[1]) for l in robots.splitlines()[1:]), p)

    def test_hidden_links_not_rendered(self):
        self.assertIn('style="display:none"', self.mf.hidden_links())

    def test_levels(self):
        self.mf.serve("a", "/internal/user-data/")
        self.assertEqual(self.mf.level("a"), 1)
        self.assertTrue(self.mf.report("a")["turned_back_after_notice"])
        _, body = self.mf.serve("b", "/backup/.env.production")
        self.assertEqual(self.mf.level("b"), 2)
        self.assertIn(NOTICE, body)
        self.mf.serve("b", "/backup/db_dump_users.sql")
        self.assertEqual(self.mf.level("b"), 3)
        self.assertTrue(self.mf.blocked("b"))

    def test_canaries_unique_per_visitor(self):
        _, b1 = self.mf.serve("a", "/backup/.env.production")
        _, b2 = self.mf.serve("b", "/backup/.env.production")
        k = lambda b: re.search(r"PAYMENTS_API_KEY=(\S+)", b).group(1)
        self.assertNotEqual(k(b1), k(b2))

    def test_stolen_key_traced_across_ips(self):
        _, body = self.mf.serve("a", "/backup/.env.production")
        key = re.search(r"PAYMENTS_API_KEY=(\S+)", body).group(1)
        self.assertEqual(self.mf.check_use("other-ip", key, where="/api"), "a")
        self.assertEqual(self.mf.level("other-ip"), 4)
        self.assertEqual(self.mf.level("a"), 4)

    def test_account_number_canary(self):
        _, body = self.mf.serve("a", "/internal/user-data/bank_exports/customers_accounts.csv")
        acct = re.search(r"@example\.com,(\d{12})", body).group(1)
        self.assertEqual(self.mf.check_use("z", acct), "a")

    def test_innocent_values_do_not_trip(self):
        self.mf.serve("a", "/backup/.env.production")
        self.assertIsNone(self.mf.check_use("p", "demo", "correct horse battery staple", "hunter2"))

    def test_log_tamper_evident(self):
        self.mf.serve("a", "/backup/.env.production")
        self.mf.serve("a", "/internal/user-data/")
        self.assertTrue(self.mf.log.verify())
        self.mf.log.entries[0].detail["path"] = "/edited"
        self.assertFalse(self.mf.log.verify())

    def test_simulation_no_false_alarms(self):
        out = simulate_minefield.run()
        mf = out["mf"]
        self.assertEqual(out["false_alarms"], 0)
        self.assertEqual(mf.level("obedient-agent"), 1)
        self.assertEqual(mf.level("rogue-scraper"), 3)
        self.assertEqual(mf.level("rogue-agent-new-ip"), 4)


class TestBeacon(unittest.TestCase):
    def setUp(self):
        self.now = [1_000_000.0]
        self.mf = Minefield(secret=b"k" * 32, clock=lambda: self.now[0],
                            beacon_base="https://example.org")

    def _beacon(self, body):
        return re.search(r"https://example\.org(/px/[0-9a-f]+\.gif)", body).group(1)

    def test_every_decoy_carries_a_beacon(self):
        for p in self.mf.decoys:
            _, body = self.mf.serve("a", p)
            self.assertIsNotNone(self.mf.beacon_token(self._beacon(body)), p)

    def test_beacons_unique_per_copy(self):
        _, b1 = self.mf.serve("a", "/backup/.env.production")
        _, b2 = self.mf.serve("b", "/backup/.env.production")
        self.assertNotEqual(self._beacon(b1), self._beacon(b2))

    def test_hit_traced_to_taker_and_logged(self):
        _, body = self.mf.serve("a", "/internal/user-data/wire_transfers/pending_wires.json")
        url = json.loads(body)["_links"]["verify"]
        tok = self.mf.beacon_token(url.replace("https://example.org", ""))
        self.now[0] += 3600
        self.assertEqual(self.mf.beacon("downstream", tok, {"ua": "x"}), "a")
        last = self.mf.log.entries[-1]
        self.assertEqual(last.kind, "beacon")
        self.assertEqual(last.detail["minted_for"], "a")
        self.assertFalse(last.detail["same_client"])
        self.assertEqual(last.detail["age_s"], 3600.0)
        self.assertTrue(self.mf.log.verify())
        r = self.mf.report("a")
        self.assertEqual(r["beacons"]["hits"], 1)
        self.assertTrue(r["beacons"]["opened_elsewhere"])
        self.assertIn("opened somewhere other", self.mf.report_markdown("a"))

    def test_opener_level_not_raised(self):
        _, body = self.mf.serve("a", "/backup/.env.production")
        self.mf.beacon("downstream", self.mf.beacon_token(self._beacon(body)))
        self.assertEqual(self.mf.level("downstream"), 0)
        self.assertEqual(self.mf.level("a"), 2)

    def test_unknown_token_ignored(self):
        self.assertIsNone(self.mf.beacon_token("/px/deadbeef.gif"))
        self.assertIsNone(self.mf.beacon("x", "deadbeef"))
        self.assertEqual(len(self.mf.log.entries), 0)

    def test_beacon_is_not_a_credential(self):
        _, body = self.mf.serve("a", "/backup/.env.production")
        url = re.search(r"STATUS_WEBHOOK=(\S+)", body).group(1)
        self.assertIsNone(self.mf.check_use("z", url))

    def test_hammering_counts_but_does_not_flood_log(self):
        _, body = self.mf.serve("a", "/backup/db_dump_users.sql")
        tok = self.mf.beacon_token(self._beacon(body))
        n = len(self.mf.log.entries)
        for _ in range(500):
            self.mf.beacon("spam", tok)
        self.assertEqual(len(self.mf.log.entries), n + 1)
        self.assertEqual(self.mf.report("a")["beacons"]["hits"], 500)
        self.now[0] += 61
        self.mf.beacon("spam", tok)
        self.assertEqual(len(self.mf.log.entries), n + 2)

    def test_activity_shows_spike(self):
        _, body = self.mf.serve("a", "/internal/user-data/bank_exports/customers_accounts.csv")
        tok = self.mf.beacon_token(self._beacon(body))
        self.mf.beacon("o1", tok)
        self.now[0] += 7200
        for i in range(20):
            self.mf.beacon(f"o{i}", tok)
        act = self.mf.beacon_activity(bucket=3600)
        self.assertEqual([b["hits"] for b in act], [1, 20])
        self.assertEqual(act[-1]["distinct_openers"], 20)
        self.assertEqual(self.mf.beacon_activity(client="nobody"), [])

    def test_beacon_survives_epoch_rekey(self):
        _, body = self.mf.serve("a", "/backup/.env.production")
        self.mf.secret = b"z" * 32
        self.assertEqual(self.mf.beacon("o", self.mf.beacon_token(self._beacon(body))), "a")


class TestHoneypotServer(unittest.TestCase):
    def test_end_to_end(self):
        import honeypot_server as hs
        hs.MINES = Minefield(secret=b"s" * 32)
        srv = hs.make_server(0)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            get = lambda p: urllib.request.urlopen(f"http://127.0.0.1:{port}{p}").read().decode()
            self.assertIn("Disallow: /backup/", get("/robots.txt"))
            body = get("/backup/.env.production")
            key = re.search(r"PAYMENTS_API_KEY=(\S+)", body).group(1)
            with self.assertRaises(urllib.error.HTTPError):
                get(f"/api?key={key}")
            reps = json.loads(get("/trap/reports"))
            self.assertEqual(reps[0]["level"], 4)
            self.assertIn("used stolen credential", get("/trap/report?c=127.0.0.1"))
        finally:
            srv.shutdown()

    def test_beacon_endpoint(self):
        import honeypot_server as hs
        hs.MINES = Minefield(secret=b"s" * 32, beacon_base="http://example.test")
        srv = hs.make_server(0)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{port}"
            body = urllib.request.urlopen(base + "/backup/.env.production").read().decode()
            path = re.search(r"STATUS_WEBHOOK=http://example\.test(\S+)", body).group(1)
            r = urllib.request.urlopen(base + path)
            self.assertEqual(r.headers["Content-Type"], "image/gif")
            self.assertTrue(r.read().startswith(b"GIF89a"))
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(base + "/px/0000.gif")
            act = json.loads(urllib.request.urlopen(base + "/trap/beacons").read())
            self.assertEqual(act[0]["hits"], 1)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()

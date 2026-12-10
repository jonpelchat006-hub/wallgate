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


if __name__ == "__main__":
    unittest.main()

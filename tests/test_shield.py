import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from wallgate.shield import Tarpit, PoisonFeed, EpochRebase  # noqa: E402


class TestTarpit(unittest.TestCase):
    def test_delay_grows_and_never_finishes(self):
        slept = []
        tp = Tarpit(chunk=1, base_delay=1.0, growth=2.0, max_delay=100.0,
                    sleep=slept.append)
        out = list(tp.drip("abcd", max_rounds=5))
        self.assertEqual(len(out), 5)                 # capped only by max_rounds
        self.assertEqual(slept, [1.0, 2.0, 4.0, 8.0, 16.0])  # climbing delay
        self.assertGreater(tp.cost_to_attacker(10), tp.cost_to_attacker(5))

    def test_concurrency_cap_protects_server(self):
        tp = Tarpit(max_concurrent=1, sleep=lambda s: None)
        g1 = tp.drip("x", max_rounds=1)
        next(g1)
        self.assertEqual(tp.active, 1)
        self.assertEqual(list(tp.drip("y", max_rounds=1)), [])  # refused: at cap
        list(g1)
        self.assertEqual(tp.active, 0)


class TestPoisonFeed(unittest.TestCase):
    def test_reproducible_within_epoch_fresh_across(self):
        pf = PoisonFeed(b"e1")
        a = pf.row("/x", 0)
        self.assertEqual(a, pf.row("/x", 0))          # deterministic in an epoch
        pf.rebase(b"e2")
        self.assertNotEqual(a, pf.row("/x", 0))       # rebase changes everything

    def test_pages_differ_but_carry_no_real_id(self):
        pf = PoisonFeed(b"e1")
        p0 = pf.page("/x", n=50, start=0)
        p1 = pf.page("/x", n=50, start=50)
        self.assertNotEqual(p0, p1)
        self.assertTrue(all("SYNTHETIC" in r["note"] for r in p0))

    def test_infinite_scroll_never_empty(self):
        pf = PoisonFeed(b"e1")
        it = pf.infinite_scroll("/x", n=10)
        for _ in range(100):
            self.assertEqual(len(next(it)), 10)


class TestEpochRebase(unittest.TestCase):
    def test_subscribers_get_new_secret_on_schedule(self):
        t = [0.0]
        er = EpochRebase(period=10.0, seed=b"s", clock=lambda: t[0])
        seen = []
        er.subscribe(seen.append)
        self.assertEqual(len(seen), 1)                # fired once on subscribe
        self.assertFalse(er.maybe_rebase())           # not time yet
        t[0] = 25.0
        self.assertTrue(er.maybe_rebase())            # two periods elapsed
        self.assertEqual(er.epoch(), 2)
        self.assertEqual(len(seen), 2)
        self.assertNotEqual(seen[0], seen[1])

    def test_force_rebase(self):
        er = EpochRebase(period=1e9, seed=b"s", clock=lambda: 0.0)
        s0 = er.secret()
        er.force()
        self.assertNotEqual(s0, er.secret())

    def test_stale_bits_math(self):
        r = EpochRebase.stale_bits(bank_rate=2.0, rounds=60, period_rounds=10)
        self.assertEqual(r["no_rebase"], 120.0)
        self.assertEqual(r["held_peak"], 20.0)        # the 10th round, just before a rebase
        self.assertEqual(r["final"], 0.0)             # last rebase flattens it


if __name__ == "__main__":
    unittest.main()

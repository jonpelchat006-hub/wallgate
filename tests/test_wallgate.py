import math
import unittest

from wallgate import (WorkWall, solve, RatePricer, LeakBudget, Quantizer,
                      RotatingSecret, linearity_test, StaggeredWall,
                      solve_staggered, SporePricer, RatchetSender,
                      RatchetReceiver, transfer, BehaviorMonitor)
import hashlib


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class TestWorkWall(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.wall = WorkWall(secret=b"k" * 32, ttl=60, clock=self.clock)

    def test_round_trip(self):
        ch = self.wall.issue("alice", 10)
        c = solve(ch)
        self.assertTrue(self.wall.verify(ch, "alice", c).ok)

    def test_replay_rejected(self):
        ch = self.wall.issue("alice", 8)
        c = solve(ch)
        self.assertTrue(self.wall.verify(ch, "alice", c).ok)
        self.assertEqual(self.wall.verify(ch, "alice", c).reason, "replayed")

    def test_other_client_cannot_spend(self):
        ch = self.wall.issue("alice", 8)
        c = solve(ch)
        self.assertEqual(self.wall.verify(ch, "mallory", c).reason, "bad signature")

    def test_lowering_bits_breaks_signature(self):
        ch = self.wall.issue("alice", 20)
        cheap = dict(ch, bits=1)
        c = solve(cheap)
        self.assertEqual(self.wall.verify(cheap, "alice", c).reason, "bad signature")

    def test_expiry(self):
        ch = self.wall.issue("alice", 6)
        c = solve(ch)
        self.clock.t += 61
        self.assertEqual(self.wall.verify(ch, "alice", c).reason, "expired")

    def test_wrong_answer(self):
        ch = self.wall.issue("alice", 16)
        c = solve(ch)
        bad = c + 1
        # c+1 could also be valid by chance (1 in 65536); find one that is not
        from wallgate.work_wall import _meets, _prefix
        while _meets(_prefix(ch), bad, 16, "sha256"):
            bad += 1
        self.assertEqual(self.wall.verify(ch, "alice", bad).reason, "insufficient work")

    def test_malformed(self):
        self.assertEqual(self.wall.verify({}, "a", 1).reason, "malformed")
        ch = self.wall.issue("a", 4)
        self.assertEqual(self.wall.verify(ch, "a", -5).reason, "malformed")
        self.assertEqual(self.wall.verify(ch, "a", "x").reason, "malformed")

    def test_scrypt_round_trip(self):
        ch = self.wall.issue("alice", 3, alg="scrypt")
        c = solve(ch)
        self.assertTrue(self.wall.verify(ch, "alice", c).ok)

    def test_switching_alg_breaks_signature(self):
        ch = self.wall.issue("alice", 4, alg="scrypt")
        cheap = dict(ch, alg="sha256")
        self.assertEqual(self.wall.verify(cheap, "alice", solve(cheap)).reason, "bad signature")

    def test_work_doubles_per_bit(self):
        # mean tries over many challenges should track 2**bits
        for bits in (6, 8, 10):
            tries = [solve(self.wall.issue("w", bits)) + 1 for _ in range(400)]
            mean = sum(tries) / len(tries)
            self.assertLess(abs(math.log2(mean) - bits), 0.35, (bits, mean))


class TestRatePricer(unittest.TestCase):
    def test_normal_user_pays_base(self):
        clk = Clock()
        p = RatePricer(base_bits=14, clock=clk)
        for _ in range(20):
            clk.t += 30
            self.assertEqual(p.price("human"), 14)

    def test_one_bit_per_doubling(self):
        clk = Clock()
        p = RatePricer(base_bits=10, max_bits=40, client_allowance=0.2,
                       global_allowance=1e9, half_life=60, clock=clk)
        last = {}
        for rate in (0.3, 0.6, 1.2, 2.4, 4.8, 9.6):
            p2 = RatePricer(base_bits=10, max_bits=40, client_allowance=0.2,
                            global_allowance=1e9, half_life=60, clock=clk)
            b = 0
            for _ in range(int(rate * 600)):
                clk.t += 1 / rate
                b = p2.price("bot")
            last[rate] = b
        steps = [last[r2] - last[r1] for r1, r2 in zip(list(last)[:-1], list(last)[1:])]
        self.assertTrue(all(s == 1 for s in steps), last)

    def test_global_pressure_hits_fleets(self):
        clk = Clock()
        p = RatePricer(base_bits=10, client_allowance=0.2, global_allowance=5,
                       half_life=60, clock=clk)
        b = 0
        for i in range(6000):  # 1000 ids, each 0.1 req/s, together 100 req/s
            clk.t += 0.01
            b = p.price(f"id{i % 1000}")
        self.assertGreaterEqual(b, 10 + 4)  # 100/5 = 20x -> +5 bits at steady state


class TestStaggered(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.wall = StaggeredWall(secret=b"k" * 32, ttl=60, clock=self.clock)

    def test_round_trip_and_replay(self):
        ch = self.wall.issue("alice", 8, 2)
        c1, c2 = solve_staggered(ch)
        self.assertTrue(self.wall.verify(ch, "alice", c1, c2).ok)
        self.assertEqual(self.wall.verify(ch, "alice", c1, c2).reason, "replayed")

    def test_junk_never_reaches_scrypt(self):
        ch = self.wall.issue("alice", 16, 2)
        for junk in range(50):
            v = self.wall.verify(ch, "alice", 10 ** 9 + junk, junk)
            self.assertEqual(v.reason, "layer 1: insufficient work")
        self.assertEqual(self.wall.scrypt_checks, 0)

    def test_failed_layer2_burns_challenge(self):
        ch = self.wall.issue("alice", 6, 8)
        from wallgate.stagger import _p1, _zero
        import hashlib as h
        c1 = next(c for c in range(10 ** 6)
                  if _zero(h.sha256(_p1(ch) + str(c).encode()).digest(), 6))
        v = self.wall.verify(ch, "alice", c1, 123456789)
        self.assertIn("burned", v.reason)
        self.assertEqual(self.wall.verify(ch, "alice", c1, 5).reason, "replayed")
        self.assertEqual(self.wall.scrypt_checks, 1)

    def test_layer2_is_chained_to_layer1(self):
        # two different layer-1 solutions give different layer-2 puzzles
        from wallgate.stagger import _p1, _p2, _zero
        import hashlib as h
        ch = self.wall.issue("alice", 4, 3)
        sols = [c for c in range(2000) if _zero(h.sha256(_p1(ch) + str(c).encode()).digest(), 4)][:2]
        self.assertEqual(len(sols), 2)
        self.assertNotEqual(_p2(ch, sols[0]), _p2(ch, sols[1]))
        c1, c2 = solve_staggered(ch)
        other = sols[1] if sols[0] == c1 else sols[0]
        from wallgate.work_wall import _digest
        if not _zero(_digest("scrypt", _p2(ch, other) + str(c2).encode()), 3):
            self.assertFalse(self.wall.verify(ch, "alice", other, c2).ok)

    def test_tampering(self):
        ch = self.wall.issue("alice", 6, 4)
        cheap = dict(ch, bits2=0)
        c1, c2 = solve_staggered(cheap)
        self.assertEqual(self.wall.verify(cheap, "alice", c1, c2).reason, "bad signature")
        self.assertEqual(self.wall.verify(ch, "mallory", c1, c2).reason, "bad signature")
        self.clock.t += 61
        self.assertEqual(self.wall.verify(ch, "alice", c1, c2).reason, "expired")


class TestSporePricer(unittest.TestCase):
    def _run(self, P, times):
        clk = Clock(0.0)
        p = P(base_bits=14, max_bits=28, clock=clk)
        out = []
        for t in times:
            clk.t = t
            out.append(p.price("c"))
        return out

    def test_people_pay_base(self):
        for pat in ([30 * i for i in range(40)],
                    [60 * i + 0.3 * j for i in range(20) for j in range(4)],
                    [20 * i + 0.2 * j for i in range(40) for j in range(2)]):
            self.assertEqual(set(self._run(SporePricer, pat)), {14})

    def test_burst_priced_sooner_and_higher(self):
        burst = [0.02 * j for j in range(50)]
        old, new = self._run(RatePricer, burst), self._run(SporePricer, burst)
        first = lambda b: next(i for i, x in enumerate(b) if x > 14)
        self.assertLess(first(new), first(old))
        self.assertGreater(sum(2 ** b for b in new), 2 * sum(2 ** b for b in old))

    def test_never_cheaper_than_rate_pricer(self):
        steady = [0.2 * i for i in range(1500)]
        old, new = self._run(RatePricer, steady), self._run(SporePricer, steady)
        self.assertTrue(all(n >= o for n, o in zip(new, old)))

    def test_price_recovers_after_burst(self):
        times = [0.02 * j for j in range(50)] + [61.0]
        self.assertLessEqual(self._run(SporePricer, times)[-1], 15)


class TestRatchet(unittest.TestCase):
    def setUp(self):
        self.seed = b"s" * 32
        self.msg = [f"data{i}".encode() for i in range(6)]
        self.stream = transfer(self.seed, self.msg)

    def _recv(self, stream):
        r = RatchetReceiver(self.seed); last = None
        for f in stream:
            last = r.receive(f)
            if not last.ok:
                return last
        return last

    def test_continuous_ok(self):
        self.assertTrue(self._recv(self.stream).ok)

    def test_drop_breaks(self):
        gap = self.stream[:2] + self.stream[3:]
        r = self._recv(gap)
        self.assertFalse(r.ok); self.assertEqual(r.index, 2)

    def test_reorder_breaks(self):
        ro = self.stream[:3] + [self.stream[4], self.stream[3]] + self.stream[5:]
        self.assertFalse(self._recv(ro).ok)

    def test_skip_ahead_breaks(self):
        self.assertFalse(self._recv([self.stream[0], self.stream[4]]).ok)

    def test_replay_chunk_breaks(self):
        self.assertFalse(self._recv([self.stream[0], self.stream[0]]).ok)


class TestBehavior(unittest.TestCase):
    def setUp(self):
        import random
        rng = random.Random(21)
        self.rng = rng
        self.sens = {"green":0,"blue":0,"teal":0,"gray":0,"yellow":1,"orange":1,"red":2,"purple":3}
        self.colors = list(self.sens)
        self.WF = {"intake":{"verify":6,"triage":3},"verify":{"review":7,"escalate":1},
                   "triage":{"review":5,"assign":4},"assign":{"review":6,"work":3},
                   "review":{"approve":5,"work":3,"reject":2},"work":{"review":6,"submit":3},
                   "submit":{"approve":4,"review":2},"approve":{"disburse":6,"archive":3},
                   "reject":{"archive":5},"escalate":{"review":5},"disburse":{"archive":6},
                   "archive":{"intake":2,"archive":1}}
        self.nodes=list(self.WF)

    def _norm(self,d):
        t=sum(d.values()); return {k:v/t for k,v in d.items()}
    def legit_path(self,L=8):
        P={n:self._norm(self.WF[n]) for n in self.WF}
        cur=self.rng.choice(["intake","triage"]); path=[cur]
        for _ in range(L-1):
            cur=self.rng.choices(list(P[cur]),weights=list(P[cur].values()))[0]; path.append(cur)
        return path

    def test_three_axes(self):
        train=[self.legit_path() for _ in range(2000)]
        mon=BehaviorMonitor(self.sens, false_alarm=0.05).fit(train)
        # smash-and-grab: every node at once -> breadth fires
        grab=self.nodes[:]
        self.assertTrue(mon.breadth.flagged(grab))
        # all-critical slow pull -> sensitivity fires (path/breadth may not)
        crit=["red","purple","red","purple"]
        self.assertTrue(mon.sensitivity.flagged(crit))
        # random forms -> path fires
        rand=[self.rng.choice(self.nodes) for _ in range(8)]
        self.assertTrue(mon.path.flagged(rand))
        # a learned legit path -> usually clean (residual case)
        clean=sum(1 for _ in range(200) if not mon.suspicious(self.legit_path()))
        self.assertGreater(clean, 170)   # ~>85% pass

    def test_false_alarm_rate_bounded(self):
        train=[self.legit_path() for _ in range(2000)]
        mon=BehaviorMonitor(self.sens, false_alarm=0.05).fit(train)
        flagged=sum(1 for _ in range(1000) if mon.suspicious(self.legit_path()))
        self.assertLess(flagged, 200)    # three axes at 5% each -> well under 20%


class TestLeakBudget(unittest.TestCase):
    def test_binary_search_extraction_fails(self):
        s = RotatingSecret(entropy_bits=32)
        budget = LeakBudget(s, fraction=0.25)
        lo, hi = 0, 2 ** 32 - 1
        start_gen = s.generation
        for q in range(32):
            mid = (lo + hi) // 2
            budget.charge("attacker", 1.0)
            if s.value > mid:
                lo = mid + 1
            else:
                hi = mid
        self.assertNotEqual(lo, None)
        self.assertGreater(s.generation, start_gen)   # it rotated mid-attack
        self.assertNotEqual(lo, s.value)              # what was found is stale

    def test_sybils_share_budget(self):
        s = RotatingSecret(entropy_bits=16)
        budget = LeakBudget(s, fraction=0.5)
        for i in range(8):
            budget.charge(f"sock{i}", 1.0)
        g = s.generation
        budget.charge("sock9", 1.0)
        self.assertEqual(s.generation, g + 1)

    def test_per_client_cap(self):
        s = RotatingSecret(entropy_bits=64)
        budget = LeakBudget(s, fraction=1.0, per_client_bits=3)
        self.assertTrue(all(budget.charge("c", 1.0) for _ in range(3)))
        self.assertFalse(budget.charge("c", 1.0))

    def test_quantizer(self):
        q = Quantizer(0.25)
        self.assertEqual(q.levels, 5)
        self.assertAlmostEqual(q.bits_per_answer, math.log2(5))
        self.assertEqual(q(0.61), 0.5)
        self.assertEqual(q(0.63), 0.75)
        self.assertEqual(q(2.0), 1.0)


class TestLensAudit(unittest.TestCase):
    def test_xor_puzzle_has_lens(self):
        import random
        rng = random.Random(1)
        rows = [rng.getrandbits(64) for _ in range(64)]
        c = rng.getrandbits(64)

        def f(x):
            out = 0
            for i, r in enumerate(rows):
                out |= (bin(r & x).count("1") & 1) << i
            return out ^ c
        self.assertTrue(linearity_test(f, 64, 64, "xor").has_linear_lens)

    def test_sha256_has_none(self):
        def f(x):
            return int.from_bytes(hashlib.sha256(x.to_bytes(8, "big")).digest()[:8], "big")
        r = linearity_test(f, 64, 64, "sha")
        self.assertFalse(r.has_linear_lens)
        self.assertLess(abs(r.bit_agreement - 0.5), 0.05)


if __name__ == "__main__":
    unittest.main()

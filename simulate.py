"""Run the defenses against simulated automated (AI-agent-style) attackers.

  python3 simulate.py

Four scenarios, all deterministic apart from measured hash speeds:
  1. Work wall: a person, a single-identity scraper agent, and a 2,000-identity
     fleet, priced by RatePricer. Reports bits asked and the cost.
  2. Hardware gap: the same prices paid on a phone-class core vs a GPU, for
     sha256 and the memory-hard scrypt mode.
  3. Oracle extraction: an agent binary-searches a 64-bit secret through a
     yes/no answer, with and without the leak budget, solo and as sybils.
  4. Lens audit: a 64-unknown XOR puzzle vs SHA-256.
  5. Staggered layers: a junk-answer flood against the scrypt check, with and
     without the SHA-256 layer in front; and what the two layers cost together.
  6. Spore pricer: bursts and people, priced by rate alone vs rate + its slope.
  7. Ratchet: a continuous winding; what a drop, reorder or skip does to it.
  8. Behavior: three detectors vs smash-and-grab, slow mimic, random padding,
     and the trained-insider residual.
"""
from __future__ import annotations

import hashlib
import math
import random
import time

from wallgate import (RatePricer, LeakBudget, RotatingSecret, linearity_test,
                      WorkWall, solve, StaggeredWall, solve_staggered, SporePricer)
from wallgate.stagger import _p1, _zero
from wallgate import (RatchetReceiver, transfer, BehaviorMonitor)

GPU_SHA256_PER_S = 2.2e10   # one RTX 4090, hashcat SHA2-256 benchmark (~22 GH/s)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def measured_rate(alg: str, seconds: float = 1.0) -> float:
    wall = WorkWall(secret=b"s" * 32)
    if alg == "sha256":
        data = b"x" * 64
        n, t0 = 0, time.perf_counter()
        while time.perf_counter() - t0 < seconds:
            for i in range(10_000):
                hashlib.sha256(data + str(i).encode()).digest()
            n += 10_000
        return n / (time.perf_counter() - t0)
    n, t0 = 0, time.perf_counter()
    while time.perf_counter() - t0 < seconds:
        hashlib.scrypt(b"x%d" % n, salt=b"wallgate", n=2 ** 14, r=8, p=1,
                       maxmem=64 * 1024 * 1024, dklen=32)
        n += 1
    return n / (time.perf_counter() - t0)


def scenario_wall():
    print("\n== 1. Work wall: who pays what (base 14 bits, +1 bit per doubling of rate) ==")
    rows = []
    for name, ids, per_id_rate, humans in [
        ("person, 1 req / 30 s", 1, 1 / 30, False),
        ("scraper agent, 1 identity, 5 req/s", 1, 5.0, False),
        ("agent fleet, 2,000 identities x 0.1 req/s", 2000, 0.1, False),
        ("a person browsing DURING the fleet attack", 2000, 0.1, True),
    ]:
        clk = Clock()
        p = RatePricer(base_bits=14, max_bits=28, client_allowance=0.2,
                       global_allowance=50, half_life=60, clock=clk)
        total_rate = ids * per_id_rate
        dt = 1 / total_rate
        steps = int(900 * total_rate)  # 15 minutes
        bits_seen = []
        human_bits = []
        next_human = 30.0
        for k in range(steps):
            clk.t += dt
            bits_seen.append(p.price(f"id{k % ids}"))
            if humans and clk.t >= next_human:
                human_bits.append(p.price("real-person"))
                next_human += 30
        tail = (human_bits if humans else bits_seen)[-max(1, len(bits_seen) // 10):]
        b = round(sum(tail) / len(tail))
        rows.append((name, total_rate, b))
    print(f"{'who':48} {'req/s':>8} {'bits':>5} {'hashes/request':>15}")
    for name, rate, b in rows:
        print(f"{name:48} {rate:8.3g} {b:5d} {2 ** b:15,}")
    return rows


def scenario_hardware(rows, sha_rate, scrypt_rate):
    print("\n== 2. The hardware gap (what one request costs) ==")
    print(f"measured here: sha256 {sha_rate:,.0f}/s per core; scrypt(16 MiB) {scrypt_rate:,.1f}/s per core")
    print(f"assumed GPU:  sha256 {GPU_SHA256_PER_S:,.0f}/s")
    print(f"{'who':48} {'core, sha256':>13} {'GPU, sha256':>13}")
    for name, rate, b in rows:
        w = 2 ** b
        print(f"{name:48} {w / sha_rate:12.3f}s {w / GPU_SHA256_PER_S * 1e6:11.1f}us")
    print("\nscrypt mode: the same 'one bit per doubling' price, but base ~3 bits")
    for b in (3, 5, 7):
        print(f"  {b} bits = {2 ** b:4d} scrypt calls = {2 ** b / scrypt_rate:6.2f}s per core, 16 MiB each")
    print("  (a GPU's edge on scrypt is bounded by memory, not hash speed; not measured here)")
    # credential stuffing budget
    n = 1_000_000
    print(f"\nCredential stuffing, {n:,} login attempts through the gate:")
    for name, rate, b in rows[1:3]:
        print(f"  {name}: {n * 2 ** b / GPU_SHA256_PER_S / 3600:8.3f} GPU-hours (sha256)")
    for b in (3, 5):
        print(f"  scrypt mode at {b} bits: {n * 2 ** b / scrypt_rate / 3600:8.0f} CPU-core-hours, "
              f"16 MiB per try")


def scenario_oracle():
    print("\n== 3. Oracle extraction: binary search for a 64-bit secret ==")
    rng = random.Random(7)

    def attack(budget: LeakBudget | None, secret: RotatingSecret, ids: int):
        lo, hi = 0, 2 ** 64 - 1
        for q in range(64):
            if budget is not None:
                budget.charge(f"sock{q % ids}", 1.0)
            mid = (lo + hi) // 2
            if secret.value > mid:
                lo = mid + 1
            else:
                hi = mid
        return lo == secret.value, secret.generation

    for label, use_budget, ids in [("no defense, 1 identity", False, 1),
                                   ("leak budget 25%, 1 identity", True, 1),
                                   ("leak budget 25%, 64 sybil identities", True, 64)]:
        wins = 0
        for trial in range(200):
            s = RotatingSecret(64)
            s.value = rng.getrandbits(64)
            b = LeakBudget(s, fraction=0.25) if use_budget else None
            ok, _ = attack(b, s, ids)
            wins += ok
        print(f"  {label:40} secret recovered in {wins}/200 attacks")
    print("  (rotation every 16 bits of answers; the sybils share one budget per secret)")


def scenario_lens():
    print("\n== 4. Lens audit: does the puzzle have a shortcut? ==")
    rng = random.Random(1)
    rows = [rng.getrandbits(64) for _ in range(64)]
    c = rng.getrandbits(64)

    def xor_puzzle(x):
        out = 0
        for i, r in enumerate(rows):
            out |= (bin(r & x).count("1") & 1) << i
        return out ^ c

    def sha_puzzle(x):
        return int.from_bytes(hashlib.sha256(x.to_bytes(8, "big")).digest()[:8], "big")

    print(" ", linearity_test(xor_puzzle, 64, 64, "XOR puzzle (64 unknowns)"))
    print(" ", linearity_test(sha_puzzle, 64, 64, "SHA-256 puzzle"))
    # solve the XOR puzzle by elimination
    target = xor_puzzle(rng.getrandbits(64))
    t0 = time.perf_counter()
    x = gf2_solve(rows, target ^ c)
    dt = time.perf_counter() - t0
    print(f"  XOR puzzle by brute force: ~2^63 tries. By Gaussian elimination: "
          f"{dt * 1e3:.2f} ms, solution correct: {x is not None and xor_puzzle(x) == target}")


def gf2_solve(rows, b):
    """Solve A x = b over GF(2); rows[i] is row i as a 64-bit mask."""
    n = 64
    aug = [(rows[i], (b >> i) & 1) for i in range(len(rows))]
    pivots = []
    r = 0
    for col in range(n):
        piv = next((i for i in range(r, len(aug)) if aug[i][0] >> col & 1), None)
        if piv is None:
            continue
        aug[r], aug[piv] = aug[piv], aug[r]
        for i in range(len(aug)):
            if i != r and aug[i][0] >> col & 1:
                aug[i] = (aug[i][0] ^ aug[r][0], aug[i][1] ^ aug[r][1])
        pivots.append(col)
        r += 1
    if any(m == 0 and v for m, v in aug[r:]):
        return None
    x = 0
    for i, col in enumerate(pivots):
        if aug[i][1]:
            x |= 1 << col
    return x


def scenario_stagger(sha_rate, scrypt_rate):
    print("\n== 5. Staggered layers: junk-answer flood against the scrypt check ==")
    n = 200
    plain = WorkWall(secret=b"s" * 32)
    ch = plain.issue("mallory", 6, alg="scrypt")
    t0 = time.perf_counter()
    for j in range(n):
        plain.verify(ch, "mallory", 10 ** 9 + j)
    t_plain = time.perf_counter() - t0

    st = StaggeredWall(secret=b"s" * 32)
    ch = st.issue("mallory", 16, 6)
    t0 = time.perf_counter()
    for j in range(n):
        st.verify(ch, "mallory", 10 ** 9 + j, j)
    t_junk = time.perf_counter() - t0
    junk_calls = st.scrypt_checks

    # attacker who pays for layer 1 each time to force a scrypt call
    st2 = StaggeredWall(secret=b"s" * 32)
    m = 60
    hashes = 0
    t_server = 0.0
    for _ in range(m):
        ch = st2.issue("mallory", 16, 6)
        p1 = _p1(ch)
        c1 = 0
        while not _zero(hashlib.sha256(p1 + str(c1).encode()).digest(), 16):
            c1 += 1
        hashes += c1 + 1
        t0 = time.perf_counter()
        st2.verify(ch, "mallory", c1, 1)
        st2.verify(ch, "mallory", c1, 2)   # second try on the same challenge
        t_server += time.perf_counter() - t0
    print(f"  {n} junk answers on ONE challenge:")
    print(f"    scrypt alone:          server spent {t_plain * 1e3:8.1f} ms ({n} scrypt calls)")
    print(f"    SHA-256 layer in front: server spent {t_junk * 1e3:8.1f} ms ({junk_calls} scrypt calls)")
    print(f"  attacker who solves layer 1 to force scrypt ({m} challenges, 2 tries each):")
    print(f"    scrypt calls forced: {st2.scrypt_checks} of {2 * m} tries (the second try hits a burned challenge)")
    print(f"    attacker paid {hashes / m:,.0f} hashes per forced call "
          f"({hashes / m / sha_rate * 1e3:.0f} ms on a core, {hashes / m / GPU_SHA256_PER_S * 1e6:.1f} us on a GPU); "
          f"server paid {t_server / m * 1e3:.0f} ms")
    print("\n  What a solver pays (layers add, they do not multiply):")
    print(f"  {'layers':34} {'CPU core':>10}")
    for label, b1, b2 in [("SHA-256 14 bits alone", 14, None), ("scrypt 3 bits alone", None, 3),
                          ("staggered: 14 bits then 3 bits", 14, 3),
                          ("staggered: 16 bits then 5 bits", 16, 5)]:
        t = (2 ** b1 / sha_rate if b1 is not None else 0) + (2 ** b2 / scrypt_rate if b2 is not None else 0)
        print(f"  {label:34} {t:9.3f}s")


def scenario_spore():
    print("\n== 6. Spore pricer: price on where the rate is heading ==")
    pats = {
        "person: 1 request / 30 s": [30 * i for i in range(60)],
        "person: page of 4 requests / min": [60 * i + 0.3 * j for i in range(30) for j in range(4)],
        "person: page of 8 requests / min": [60 * i + 0.1 * j for i in range(30) for j in range(8)],
        "bot: 50 requests in 1 s, every 5 min": [300 * i + 0.02 * j for i in range(6) for j in range(50)],
        "bot: 200 requests in 10 s, every 10 min": [600 * i + 0.05 * j for i in range(3) for j in range(200)],
        "bot: 5 s pulses of 12 req/s each minute": [60 * i + j / 12 for i in range(15) for j in range(60)],
        "bot: steady 5 req/s": [0.2 * i for i in range(4500)],
    }
    print(f"  {'pattern':42} {'rate only':>10} {'+ slope':>10} {'free requests before price moves':>34}")
    for label, times in pats.items():
        res = []
        for P in (RatePricer, SporePricer):
            clk = Clock()
            p = P(base_bits=14, max_bits=28, clock=clk)
            bits = []
            for t in times:
                clk.t = t
                bits.append(p.price("c"))
            first = next((i for i, b in enumerate(bits) if b > 14), None)
            res.append((sum(2 ** b for b in bits) / len(bits) / 2 ** 14, first))
        (w0, f0), (w1, f1) = res
        free = "never moves" if f0 is None and f1 is None else f"{f0 if f0 is not None else 'never'} -> {f1}"
        print(f"  {label:42} {w0:9.1f}x {w1:9.1f}x {free:>34}")
    print("  (work per request, as a multiple of the base price)")


def scenario_ratchet():
    print("\n== 7. Ratchet: the continuous winding ==")
    seed=b"s"*32; msg=[f"data{i}".encode() for i in range(6)]
    stream=transfer(seed,msg)
    def recv(st):
        r=RatchetReceiver(seed); last=None
        for f in st:
            last=r.receive(f)
            if not last.ok: return last.reason+f" at chunk {last.index}"
        return "continuous"
    print(f"  continuous transfer      : {recv(stream)}")
    print(f"  attacker drops a chunk    : {recv(stream[:2]+stream[3:])}")
    print(f"  attacker reorders chunks  : {recv(stream[:3]+[stream[4],stream[3]]+stream[5:])}")
    print(f"  attacker skips ahead      : {recv([stream[0],stream[4]])}")
    print("  rate = 1 chunk per click; no pulling 2 per click; total bounded by the leak budget")


def scenario_behavior():
    import random
    print("\n== 8. Behavior detectors (false alarm set to 5% per axis) ==")
    rng=random.Random(21)
    # one namespace: workflow steps, each with a sensitivity (0 mundane .. 3 critical)
    WF={"intake":{"verify":6,"triage":3},"verify":{"review":7,"escalate":1},
        "triage":{"review":5,"assign":4},"assign":{"review":6,"work":3},
        "review":{"approve":5,"work":3,"reject":2},"work":{"review":6,"submit":3},
        "submit":{"approve":4,"review":2},"approve":{"disburse":6,"archive":3},
        "reject":{"archive":5},"escalate":{"review":5},"disburse":{"archive":6},
        "archive":{"intake":2,"archive":1}}
    SENS={"intake":0,"triage":0,"assign":0,"work":0,"archive":0,"reject":0,
          "verify":1,"review":1,"submit":1,"escalate":2,"approve":3,"disburse":3}
    nodes=list(WF)
    norm=lambda d:{k:v/sum(d.values()) for k,v in d.items()}
    P={n:norm(WF[n]) for n in WF}
    def legit(L=8):
        cur=rng.choice(["intake","triage"]); path=[cur]
        for _ in range(L-1): cur=rng.choices(list(P[cur]),weights=list(P[cur].values()))[0]; path.append(cur)
        return path
    train=[legit() for _ in range(3000)]
    mon=BehaviorMonitor(SENS, false_alarm=0.05).fit(train)
    def rate(gen,axis,n=400):
        return sum((mon.suspicious(gen()) if axis=="any" else mon.flags(gen())[axis]) for _ in range(n))/n*100
    grab=lambda: nodes[:]                                    # everything at once
    mimic=lambda: ["approve","disburse","approve","disburse"]  # narrow, all-critical, but approve<->disburse isn't a real loop
    mimic_coherent=lambda: ["review","approve","disburse","archive"]  # coherent AND critical-heavy
    rand=lambda: [rng.choice(nodes) for _ in range(8)]       # random forms
    insider=legit                                            # learned the real workflow
    print(f"  {'session':36}{'breadth':>9}{'sens':>7}{'path':>7}{'any':>7}")
    for name,gen in [("legit user",legit),("smash-and-grab (everything)",grab),
                     ("slow pull, critical, coherent path",mimic_coherent),
                     ("random-form padding",rand),
                     ("trained insider (real path)",insider)]:
        print(f"  {name:36}{rate(gen,'breadth'):8.0f}%{rate(gen,'sensitivity'):6.0f}%{rate(gen,'path'):6.0f}%{rate(gen,'any'):6.0f}%")
    print("  the critical-but-coherent pull is caught by sensitivity though its path looks normal;")
    print("  random padding is caught by path though its volume looks normal;")
    print("  the trained insider evades all three -> bounded only by the leak budget's total cap")


if __name__ == "__main__":
    sha_rate = measured_rate("sha256")
    scrypt_rate = measured_rate("scrypt", 2.0)
    rows = scenario_wall()
    scenario_hardware(rows, sha_rate, scrypt_rate)
    scenario_oracle()
    scenario_lens()
    scenario_stagger(sha_rate, scrypt_rate)
    scenario_spore()
    scenario_ratchet()
    scenario_behavior()

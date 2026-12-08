"""Price a request in bits from how hard a client (and everyone) is pushing.

Rule: one extra bit per doubling of rate above the allowance. Since work per
request is 2**bits, a client at k times the allowance pays about k times as
much per request, so its total work grows like k**2 while a normal user stays
at the base price. That is Part 4's exchange rate (one doubling of work per
bit) applied to rate instead of resolution.

A global term does the same for total traffic, so a fleet that spreads across
many identities (each one under the allowance) still raises the floor for the
fleet as a whole. Honest limit: during that, legitimate users pay the raised
floor too.
"""
from __future__ import annotations

import math
import threading
import time


class _EWMA:
    __slots__ = ("rate", "t")

    def __init__(self, t: float):
        self.rate = 0.0
        self.t = t

    def hit(self, now: float, half_life: float) -> float:
        dt = max(0.0, now - self.t)
        decay = 0.5 ** (dt / half_life)
        # rate in events per second, decayed continuously
        self.rate = self.rate * decay + (math.log(2) / half_life)
        self.t = now
        return self.rate

    def peek(self, now: float, half_life: float) -> float:
        return self.rate * 0.5 ** (max(0.0, now - self.t) / half_life)


class RatePricer:
    def __init__(self, base_bits: int = 14, max_bits: int = 28,
                 client_allowance: float = 0.2,   # requests/second a person plausibly makes
                 global_allowance: float = 50.0,  # requests/second the service expects in total
                 half_life: float = 60.0, clock=time.time):
        self.base_bits = base_bits
        self.max_bits = max_bits
        self.client_allowance = client_allowance
        self.global_allowance = global_allowance
        self.half_life = half_life
        self.clock = clock
        self._clients: dict[str, _EWMA] = {}
        self._global = _EWMA(clock())
        self._lock = threading.Lock()

    @staticmethod
    def _extra(rate: float, allowance: float) -> int:
        if rate <= allowance:
            return 0
        return math.ceil(math.log2(rate / allowance))

    def price(self, client_id: str) -> int:
        """Record a request and return the bits to ask for."""
        now = self.clock()
        with self._lock:
            e = self._clients.get(client_id)
            if e is None:
                e = self._clients[client_id] = _EWMA(now)
            r_client = e.hit(now, self.half_life)
            r_global = self._global.hit(now, self.half_life)
            if len(self._clients) > 100_000:
                self._prune(now)
        bits = (self.base_bits + self._extra(r_client, self.client_allowance)
                + self._extra(r_global, self.global_allowance))
        return min(self.max_bits, bits)

    def _prune(self, now: float) -> None:
        dead = [k for k, e in self._clients.items()
                if e.peek(now, self.half_life) < self.client_allowance / 64]
        for k in dead:
            del self._clients[k]


class SporePricer(RatePricer):
    """RatePricer plus a derivative chain: price on where the rate is heading.

    From the Spore notes (Shovelcat Part X): treat position -> velocity ->
    acceleration as one coupled chain, so the higher derivative predicts the
    lower one. Here the request count is position, the rate is velocity, and the
    change in rate is acceleration.

    RatePricer smooths the rate over a 60 s half-life, so a burst is over before
    the price moves. This adds two quicker estimates of the rate (5 s and 15 s
    half-lives). Their difference is the acceleration: positive while the rate
    is climbing. The projected rate is fast + (fast - mid), and the price is set
    on the larger of the slow rate and that projection, so a burst is priced
    while it is still arriving. When it ends the fast estimate decays within
    seconds and the price falls back.

    `burst_free` is how many back-to-back requests cost nothing extra, so that a
    person loading a page (a handful of requests at once) is not charged.
    """

    def __init__(self, *args, fast_half_life: float = 5.0, mid_half_life: float = 15.0,
                 burst_free: int = 8, **kw):
        super().__init__(*args, **kw)
        self.fast_half_life = fast_half_life
        self.mid_half_life = mid_half_life
        # N instant hits push the fast estimate to N * ln2 / half_life
        self.burst_allowance = burst_free * math.log(2) / fast_half_life
        self._fast: dict[str, tuple[_EWMA, _EWMA]] = {}
        t = self.clock()
        self._gfast = (_EWMA(t), _EWMA(t))

    def _project(self, pair: tuple[_EWMA, _EWMA], now: float) -> float:
        fast = pair[0].hit(now, self.fast_half_life)
        mid = pair[1].hit(now, self.mid_half_life)
        return fast + max(0.0, fast - mid)

    def price(self, client_id: str) -> int:
        now = self.clock()
        with self._lock:
            e = self._clients.get(client_id)
            if e is None:
                e = self._clients[client_id] = _EWMA(now)
            pair = self._fast.get(client_id)
            if pair is None:
                pair = self._fast[client_id] = (_EWMA(now), _EWMA(now))
            slow_c = e.hit(now, self.half_life)
            slow_g = self._global.hit(now, self.half_life)
            proj_c = self._project(pair, now)
            proj_g = self._project(self._gfast, now)
            if len(self._clients) > 100_000:
                self._prune(now)
                for k in [k for k in self._fast if k not in self._clients]:
                    del self._fast[k]
        # the global burst allowance scales with the global allowance
        g_burst = self.burst_allowance * self.global_allowance / self.client_allowance
        bits = (self.base_bits
                + max(self._extra(slow_c, self.client_allowance),
                      self._extra(proj_c, self.burst_allowance))
                + max(self._extra(slow_g, self.global_allowance),
                      self._extra(proj_g, g_burst)))
        return min(self.max_bits, bits)

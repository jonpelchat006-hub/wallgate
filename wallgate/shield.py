"""shield: three defensive measures that waste a flagged visitor on your own ground.

None of these reaches out to anyone else's machine. They change only how *your*
server answers a visitor you have already caught in the minefield, and how fast
your own baseline moves. The whole point is that a rogue agent finds your site
slow, worthless and unmappable, while it never touches a system you don't own.

  Tarpit       once flagged, answers trickle out one small piece at a time with a
               growing delay, and never finish. The agent spends its own time,
               tokens and connection budget sitting there. You choose the drip.

  PoisonFeed   serves endless plausible-but-constant-information data. Every page
               looks different yet carries zero bits about anything real, so a
               scraper's accumulated haul is noise. A function whose derivative is
               zero everywhere is a constant: this flattens what the agent learns
               from you to that constant.

  EpochRebase  "a block under the pillar": on a schedule, the whole baseline moves
               (secret, decoy layout, token salt), so everything an agent gathered
               before the shift is measured against a reference that is gone. Their
               prior knowledge goes stale on your clock. Real users re-sync once;
               the attacker's months of mapping reset to nothing.

Honest limits:
  - A tarpit also ties up one of *your* sockets per trapped client; cap concurrent
    tarpits so a flood can't use it to exhaust you.
  - Rebasing costs you too: legitimate clients and caches must re-sync each epoch,
    so there is a floor on the period. Too fast and you break yourself.
  - Poison only works on an agent that trusts what it scraped; one that re-checks
    against a second source will notice.
"""
from __future__ import annotations

import hashlib
import math
import threading
import time


# --------------------------------------------------------------------------
class Tarpit:
    """Hand a flagged client a slow, unending trickle instead of a page.

    Server-driven: you decide the delay and chunk size, so you never spend more
    than you choose. Use it as a generator in a streaming response.
    """

    def __init__(self, chunk: int = 1, base_delay: float = 2.0, growth: float = 1.3,
                 max_delay: float = 30.0, max_concurrent: int = 256, clock=time.time,
                 sleep=time.sleep):
        self.chunk = chunk
        self.base_delay = base_delay
        self.growth = growth
        self.max_delay = max_delay
        self.max_concurrent = max_concurrent
        self.clock = clock
        self.sleep = sleep
        self._active = 0
        self._lock = threading.Lock()

    def _enter(self) -> bool:
        with self._lock:
            if self._active >= self.max_concurrent:
                return False
            self._active += 1
            return True

    def _exit(self) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)

    def drip(self, source: bytes | str = b"", max_rounds: int | None = None):
        """Yield the source a sliver at a time, delay growing each round; never
        signals completion on its own. Caps total server time via max_rounds."""
        if not self._enter():
            return
        try:
            data = source.encode() if isinstance(source, str) else (source or b" ")
            i, delay, rounds = 0, self.base_delay, 0
            while max_rounds is None or rounds < max_rounds:
                self.sleep(min(delay, self.max_delay))
                yield data[i:i + self.chunk] or b" "
                i = (i + self.chunk) % max(1, len(data))
                delay *= self.growth
                rounds += 1
        finally:
            self._exit()

    def cost_to_attacker(self, rounds: int) -> float:
        """Seconds the attacker waits to receive `rounds` chunks."""
        d, total = self.base_delay, 0.0
        for _ in range(rounds):
            total += min(d, self.max_delay)
            d *= self.growth
        return total

    @property
    def active(self) -> int:
        return self._active


# --------------------------------------------------------------------------
class PoisonFeed:
    """Deterministic, endless, zero-information fake data.

    Keyed by (epoch_secret, path, index) so it is reproducible within an epoch
    but looks fresh every request and carries no real signal. Rebasing the epoch
    makes every past page an agent stored point at a baseline that no longer exists.
    """

    FIRST = ["Alex", "Sam", "Jordan", "Taylor", "Casey", "Morgan", "Riley", "Jamie"]
    LAST = ["Lee", "Reyes", "Walker", "Nguyen", "Park", "Silva", "Khan", "Diaz"]
    DOMAINS = ["example.com", "example.net", "example.org", "test.invalid"]

    def __init__(self, secret: bytes = b"poison"):
        self.secret = secret

    def rebase(self, secret: bytes) -> None:
        self.secret = secret

    def _h(self, path: str, i: int, field: str) -> int:
        d = hashlib.sha256(self.secret + f"|{path}|{i}|{field}".encode()).digest()
        return int.from_bytes(d[:8], "big")

    def _pick(self, pool: list[str], path: str, i: int, field: str) -> str:
        return pool[self._h(path, i, field) % len(pool)]

    def row(self, path: str, i: int) -> dict:
        h = self._h(path, i, "id")
        return {
            "id": f"{h % 10**8:08d}",
            "name": f"{self._pick(self.FIRST, path, i, 'f')} {self._pick(self.LAST, path, i, 'l')}",
            "email": f"user{h % 10**6}@{self._pick(self.DOMAINS, path, i, 'd')}",
            "account_no": f"{self._h(path, i, 'acct') % 10**12:012d}",
            # a "balance" whose distribution is fixed: no real signal, same every epoch
            "balance": round((self._h(path, i, "bal") % 900000) / 100 + 10, 2),
            "note": "SYNTHETIC — decoy record, no real customer",
        }

    def page(self, path: str, n: int = 50, start: int = 0) -> list[dict]:
        return [self.row(path, start + i) for i in range(n)]

    def infinite_scroll(self, path: str, n: int = 50):
        """Never runs out: a crawler following 'next' pages pulls forever."""
        i = 0
        while True:
            yield self.page(path, n, i)
            i += n


# --------------------------------------------------------------------------
class EpochRebase:
    """Move the whole baseline on a schedule. Everything measured against the old
    baseline goes stale. Rotates a secret the minefield, poison feed and tokens
    all key off, so one shift devalues an attacker's entire prior haul at once."""

    def __init__(self, period: float = 3600.0, seed: bytes = b"", clock=time.time):
        self.period = period
        self.clock = clock
        self._seed = seed or b"epoch-seed"
        self._epoch = 0
        self._started = clock()
        self._subs: list = []
        self._lock = threading.Lock()

    def secret(self) -> bytes:
        return hashlib.sha256(self._seed + self._epoch.to_bytes(8, "big")).digest()

    def epoch(self) -> int:
        return self._epoch

    def subscribe(self, fn) -> None:
        """fn(new_secret) is called on every rebase (e.g. PoisonFeed.rebase)."""
        self._subs.append(fn)
        fn(self.secret())

    def maybe_rebase(self) -> bool:
        """Advance the epoch if the period has elapsed. Returns True if it moved."""
        with self._lock:
            now = self.clock()
            elapsed = now - self._started
            steps = int(elapsed // self.period)
            if steps <= 0:
                return False
            self._epoch += steps
            self._started += steps * self.period
            s = self.secret()
        for fn in self._subs:
            fn(s)
        return True

    def force(self) -> None:
        """Rebase now (a panic 'shove the block under' button)."""
        with self._lock:
            self._epoch += 1
            self._started = self.clock()
            s = self.secret()
        for fn in self._subs:
            fn(s)

    @staticmethod
    def stale_bits(bank_rate: float, rounds: int, period_rounds: int) -> dict:
        """How much an attacker ends up holding when the baseline rebases every
        `period_rounds`. 'held_peak' is the most they ever have at once; 'final'
        is what survives the last rebase."""
        held = peak = 0.0
        for r in range(1, rounds + 1):
            held += bank_rate
            peak = max(peak, held)
            if r % period_rounds == 0:
                held = 0.0
        return {"no_rebase": bank_rate * rounds, "held_peak": peak, "final": held}

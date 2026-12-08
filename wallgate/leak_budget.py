"""Stop an attacker from reading a secret out one answer at a time.

Part 5 showed self-reducibility: with a perfect yes/no reading of "can the rest
still reach the wall?", n plugs recover an n-bit answer. Every oracle that
answers questions about a secret (a password check, a classifier's score, a
model asked 'does the hidden prompt contain X?') is that reading. An automated
attacker - an AI agent included - only has to ask enough questions.

Two levers, both from the floor work:
  - Quantizer (Part 4, the coarse observer): round what you return to a step h.
    Changes smaller than h become invisible, and each answer carries at most
    log2(levels) bits.
  - LeakBudget: count the bits handed out about each secret across ALL clients
    (so splitting the attack over many identities does not help) and rotate the
    secret before the total reaches its entropy. If the budget is below the
    secret's entropy, the self-reduction can never finish.
"""
from __future__ import annotations

import math
import secrets
import threading
import time


class Quantizer:
    def __init__(self, step: float, lo: float = 0.0, hi: float = 1.0):
        if step <= 0:
            raise ValueError("step must be positive")
        self.step, self.lo, self.hi = step, lo, hi

    @property
    def levels(self) -> int:
        return int(math.floor((self.hi - self.lo) / self.step)) + 1

    @property
    def bits_per_answer(self) -> float:
        return math.log2(self.levels)

    def __call__(self, x: float) -> float:
        x = min(self.hi, max(self.lo, x))
        return self.lo + round((x - self.lo) / self.step) * self.step


class RotatingSecret:
    """A secret that is replaced once its leak budget is spent."""

    def __init__(self, entropy_bits: int = 64, on_rotate=None):
        self.entropy_bits = entropy_bits
        self.on_rotate = on_rotate
        self.generation = 0
        self.value = secrets.randbits(entropy_bits)

    def rotate(self) -> None:
        self.value = secrets.randbits(self.entropy_bits)
        self.generation += 1
        if self.on_rotate:
            self.on_rotate(self)


class LeakBudget:
    """Charge each answer its information content; refuse or rotate when spent.

    `fraction` is the share of the secret's entropy you allow out per generation.
    Below 1.0 a complete extraction is impossible within one generation; the
    default 0.25 leaves a wide margin for answers that leak less than their
    nominal bits (which only helps the defender).
    """

    def __init__(self, secret: RotatingSecret, fraction: float = 0.25,
                 per_client_bits: float | None = None, clock=time.time):
        self.secret = secret
        self.fraction = fraction
        self.per_client_bits = per_client_bits
        self.clock = clock
        self._spent_total = 0.0
        self._spent_client: dict[str, float] = {}
        self._lock = threading.Lock()

    @property
    def limit(self) -> float:
        return self.secret.entropy_bits * self.fraction

    def charge(self, client_id: str, bits: float) -> bool:
        """Return True if the answer may be given. Rotates when the budget runs out."""
        with self._lock:
            used_c = self._spent_client.get(client_id, 0.0)
            if self.per_client_bits is not None and used_c + bits > self.per_client_bits:
                return False
            if self._spent_total + bits > self.limit:
                self.secret.rotate()
                self._spent_total = 0.0
                self._spent_client.clear()
                used_c = 0.0
            self._spent_total += bits
            self._spent_client[client_id] = used_c + bits
            return True

    @staticmethod
    def bits_for(levels: int) -> float:
        return math.log2(max(2, levels))

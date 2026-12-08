"""Check a puzzle for a hidden linear lens before trusting it as a wall.

Parts 10 and 13: random XOR-SAT and the 'salt' (linear) SHA variant look hard
to clause search, yet Gaussian elimination walks straight through them (889 row
operations at n = 200; all 64 salt rounds with 256 unknown bits in 0.04 s). An
AI attacker that recognizes the structure will pick that lens. So a defense
must only rest on a function with no known lens.

This runs the Blum-Luby-Rubinfeld affinity test: for a function f on n-bit
inputs, an affine f satisfies f(x^y^z) = f(x)^f(y)^f(z) for all x, y, z. A
random-looking function agrees on each output bit only about half the time.
Passing means: there is a linear lens; do not use it as a wall.

It only catches linear (degree-1) structure. Failing it is necessary, not
sufficient: carries, low-degree and differential structure need their own
checks, which is why the gate uses SHA-256 rather than anything home-made.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable


@dataclass
class LensReport:
    name: str
    trials: int
    bit_agreement: float   # mean fraction of output bits where the affine identity holds
    exact_hits: int        # trials where every output bit agreed

    @property
    def has_linear_lens(self) -> bool:
        return self.exact_hits == self.trials

    def __str__(self) -> str:
        verdict = "LINEAR LENS FOUND - not a wall" if self.has_linear_lens else "no linear lens seen"
        return (f"{self.name}: bit agreement {self.bit_agreement:.3f}, "
                f"identity held {self.exact_hits}/{self.trials} -> {verdict}")


def linearity_test(f: Callable[[int], int], in_bits: int, out_bits: int,
                   name: str = "f", trials: int = 200, seed: int = 0) -> LensReport:
    rng = random.Random(seed)
    agree = 0
    exact = 0
    for _ in range(trials):
        x, y, z = (rng.getrandbits(in_bits) for _ in range(3))
        diff = f(x ^ y ^ z) ^ f(x) ^ f(y) ^ f(z)
        wrong = bin(diff).count("1")
        agree += out_bits - wrong
        exact += wrong == 0
    return LensReport(name, trials, agree / (trials * out_bits), exact)

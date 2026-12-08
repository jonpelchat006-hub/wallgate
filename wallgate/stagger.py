"""Two staggered layers: a fast SHA-256 layer chained into a memory-hard scrypt layer.

Why two, and why chained (Part 12): two layers of the same kind that can be
worked independently are no stronger than one (double DES fell to meet in the
middle). Here the layers differ in kind (hash speed vs memory) and layer 2's
puzzle is built from layer 1's solution, so layer 2 cannot be started, farmed
out or stockpiled before layer 1 is done.

What the stagger buys in practice is on the SERVER side. Checking a scrypt
answer costs the server one scrypt call (tens of ms and 16 MiB). With scrypt
alone, an attacker can take one challenge and submit junk answers all day, each
forcing a scrypt call. Here:
  - layer 1 is checked first with one SHA-256; junk fails for almost nothing;
  - the server runs scrypt only after layer 1 holds;
  - a failed layer-2 check burns the challenge, so each forced scrypt call costs
    the attacker a fresh challenge and a fresh layer-1 solution.

The attacker's total work is 2**bits1 hashes PLUS 2**bits2 scrypt calls. The
layers add; they do not multiply.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time

from .work_wall import Verdict, _digest


def _p1(ch: dict) -> bytes:
    return (f"wallgate/v2|{ch['nonce']}|{ch['bits1']}|{ch['bits2']}|"
            f"{ch['exp']}|{ch['sig']}|").encode()


def _p2(ch: dict, c1: int) -> bytes:
    link = hashlib.sha256(_p1(ch) + str(c1).encode()).hexdigest()
    return _p1(ch) + link.encode() + b"|"


def _zero(d: bytes, bits: int) -> bool:
    return bits == 0 or int.from_bytes(d, "big") >> (256 - bits) == 0


def solve_staggered(ch: dict) -> tuple[int, int]:
    p1, b1, b2 = _p1(ch), int(ch["bits1"]), int(ch["bits2"])
    c1 = 0
    while not _zero(hashlib.sha256(p1 + str(c1).encode()).digest(), b1):
        c1 += 1
    p2 = _p2(ch, c1)
    c2 = 0
    while not _zero(_digest("scrypt", p2 + str(c2).encode()), b2):
        c2 += 1
    return c1, c2


class StaggeredWall:
    def __init__(self, secret: bytes | None = None, ttl: float = 120.0,
                 max_bits1: int = 30, max_bits2: int = 12, clock=time.time):
        self.secret = secret or secrets.token_bytes(32)
        self.ttl, self.max_bits1, self.max_bits2, self.clock = ttl, max_bits1, max_bits2, clock
        self._spent: dict[str, float] = {}
        self._lock = threading.Lock()
        self.scrypt_checks = 0   # how many times the server paid for scrypt

    def _sign(self, client_id: str, nonce: str, b1: int, b2: int, exp: int) -> str:
        msg = f"v2|{client_id}|{nonce}|{b1}|{b2}|{exp}".encode()
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:32]

    def issue(self, client_id: str, bits1: int, bits2: int) -> dict:
        b1 = max(0, min(self.max_bits1, int(bits1)))
        b2 = max(0, min(self.max_bits2, int(bits2)))
        nonce = secrets.token_hex(12)
        exp = int(self.clock() + self.ttl)
        return {"nonce": nonce, "bits1": b1, "bits2": b2, "exp": exp,
                "sig": self._sign(client_id, nonce, b1, b2, exp)}

    def verify(self, ch: dict, client_id: str, c1: int, c2: int) -> Verdict:
        try:
            nonce, b1, b2, exp, sig = (str(ch["nonce"]), int(ch["bits1"]), int(ch["bits2"]),
                                       int(ch["exp"]), str(ch["sig"]))
            c1, c2 = int(c1), int(c2)
        except (KeyError, TypeError, ValueError, AttributeError):
            return Verdict(False, "malformed")
        if c1 < 0 or c2 < 0 or not (0 <= b1 <= 256 and 0 <= b2 <= 256):
            return Verdict(False, "malformed")
        if not hmac.compare_digest(sig, self._sign(client_id, nonce, b1, b2, exp)):
            return Verdict(False, "bad signature")
        now = self.clock()
        if now > exp:
            return Verdict(False, "expired")
        # layer 1: one SHA-256. Junk stops here.
        if not _zero(hashlib.sha256(_p1(ch) + str(c1).encode()).digest(), b1):
            return Verdict(False, "layer 1: insufficient work")
        # claim the challenge BEFORE paying for scrypt, so it can force at most one call
        with self._lock:
            if len(self._spent) > 4096:
                for k in [k for k, e in self._spent.items() if e < now]:
                    del self._spent[k]
            if nonce in self._spent:
                return Verdict(False, "replayed")
            self._spent[nonce] = exp
            self.scrypt_checks += 1
        if not _zero(_digest("scrypt", _p2(ch, c1) + str(c2).encode()), b2):
            return Verdict(False, "layer 2: insufficient work (challenge burned)")
        return Verdict(True, "ok")

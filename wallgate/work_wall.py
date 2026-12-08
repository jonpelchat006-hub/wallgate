"""Proof-of-work challenges: cheap to check, costly to find.

The server signs a challenge; the client must find a counter c such that
SHA-256(prefix || c) starts with `bits` zero bits. Expected work is 2**bits
hashes; checking is one hash plus one HMAC. This is the resolution/work wall
from Part 4 turned around: each extra bit asked for doubles the attacker's work
and costs the server nothing.

SHA-256 is used because Part 13 found no lens that sees through it at full
depth (general SAT solvers did worse than counting), and the literature agrees.
Do not swap in a 'clever' NP puzzle: see lens_audit.py for why.

Stateless: the challenge carries its own signature and expiry. A small replay
cache stops one solution from being spent twice.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import threading
import time
from dataclasses import dataclass


def leading_zero_bits(digest: bytes) -> int:
    n = int.from_bytes(digest, "big")
    return 256 - n.bit_length()


# Two hash choices. sha256: fast, no known lens, but a GPU computes it ~10^4 to
# 10^5 times faster than a phone. scrypt: memory-hard (16 MiB per try with these
# settings), which narrows that gap: Part 12's "the price of meeting is room" -
# memory is the resource an attacker can't buy as cheaply as hash speed.
ALGS = ("sha256", "scrypt")
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1


def _digest(alg: str, data: bytes) -> bytes:
    if alg == "sha256":
        return hashlib.sha256(data).digest()
    if alg == "scrypt":
        return hashlib.scrypt(data, salt=b"wallgate", n=SCRYPT_N, r=SCRYPT_R,
                              p=SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
    raise ValueError(f"unknown alg {alg!r}")


def _prefix(ch: dict) -> bytes:
    return (f"wallgate/v1|{ch.get('alg', 'sha256')}|{ch['nonce']}|{ch['bits']}|"
            f"{ch['exp']}|{ch['sig']}|").encode()


def _meets(prefix: bytes, counter: int, bits: int, alg: str = "sha256") -> bool:
    d = _digest(alg, prefix + str(counter).encode())
    return int.from_bytes(d, "big") >> (256 - bits) == 0 if bits else True


def solve(challenge: dict, max_tries: int | None = None) -> int:
    """Client side: find a counter. Expected 2**bits hashes."""
    alg = challenge.get("alg", "sha256")
    prefix = _prefix(challenge)
    bits = int(challenge["bits"])
    target_shift = 256 - bits
    c = 0
    while True:
        if bits == 0 or int.from_bytes(_digest(alg, prefix + str(c).encode()), "big") >> target_shift == 0:
            return c
        c += 1
        if max_tries is not None and c >= max_tries:
            raise TimeoutError("no solution within max_tries")


@dataclass
class Verdict:
    ok: bool
    reason: str


class WorkWall:
    def __init__(self, secret: bytes | None = None, ttl: float = 120.0,
                 min_bits: int = 0, max_bits: int = 30, clock=time.time):
        self.secret = secret or secrets.token_bytes(32)
        self.ttl = ttl
        self.min_bits = min_bits
        self.max_bits = max_bits
        self.clock = clock
        self._spent: dict[str, float] = {}
        self._lock = threading.Lock()

    def _sign(self, client_id: str, nonce: str, bits: int, exp: int, alg: str) -> str:
        msg = f"{client_id}|{alg}|{nonce}|{bits}|{exp}".encode()
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:32]

    def issue(self, client_id: str, bits: int, alg: str = "sha256") -> dict:
        if alg not in ALGS:
            raise ValueError(f"unknown alg {alg!r}")
        bits = max(self.min_bits, min(self.max_bits, int(bits)))
        nonce = secrets.token_hex(12)
        exp = int(self.clock() + self.ttl)
        return {"alg": alg, "nonce": nonce, "bits": bits, "exp": exp,
                "sig": self._sign(client_id, nonce, bits, exp, alg)}

    def verify(self, challenge: dict, client_id: str, counter: int) -> Verdict:
        try:
            nonce, bits, exp, sig = (str(challenge["nonce"]), int(challenge["bits"]),
                                     int(challenge["exp"]), str(challenge["sig"]))
            alg = str(challenge.get("alg", "sha256"))
            counter = int(counter)
        except (KeyError, TypeError, ValueError, AttributeError):
            return Verdict(False, "malformed")
        if counter < 0 or alg not in ALGS or not 0 <= bits <= 256:
            return Verdict(False, "malformed")
        if not hmac.compare_digest(sig, self._sign(client_id, nonce, bits, exp, alg)):
            return Verdict(False, "bad signature")  # forged, altered, or another client's
        now = self.clock()
        if now > exp:
            return Verdict(False, "expired")
        if not _meets(_prefix(challenge), counter, bits, alg):
            return Verdict(False, "insufficient work")
        with self._lock:
            self._gc(now)
            if nonce in self._spent:
                return Verdict(False, "replayed")
            self._spent[nonce] = exp
        return Verdict(True, "ok")

    def _gc(self, now: float) -> None:
        if len(self._spent) > 4096:
            for k in [k for k, e in self._spent.items() if e < now]:
                del self._spent[k]

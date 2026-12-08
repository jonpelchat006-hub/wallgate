"""A ratchet channel: a continuous winding that must stay in lock-step.

Both sides advance the same key by hashing, one click per chunk, and each chunk
carries an HMAC tag binding it to the current click. Continuity is required: a
dropped, reordered, replayed or skipped chunk breaks the winding and is caught
at once. The click is the channel's transfer rate; you cannot pull two chunks on
one click, so speed buys an attacker nothing. Combined with a leak budget on the
receiver, the total that can cross before a rekey is bounded.

This is a standard hash ratchet (the shape behind forward-secure channels). It
enforces order, continuity and rate; it does NOT prove the far end is friendly.
A holder of the key rides the winding at the normal rate like anyone else.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass


def _advance(k: bytes) -> bytes:
    return hashlib.sha256(b"wallgate/ratchet/step" + k).digest()


def _tag(k: bytes, chunk: bytes) -> bytes:
    return hmac.new(k, chunk, hashlib.sha256).digest()


class RatchetSender:
    def __init__(self, seed: bytes):
        self._k = seed

    def send(self, chunk: bytes) -> tuple[bytes, bytes]:
        t = _tag(self._k, chunk)
        self._k = _advance(self._k)
        return chunk, t


@dataclass
class RecvResult:
    ok: bool
    index: int
    reason: str


class RatchetReceiver:
    def __init__(self, seed: bytes):
        self._k = seed
        self.index = 0

    def receive(self, framed: tuple[bytes, bytes]) -> RecvResult:
        chunk, t = framed
        if not hmac.compare_digest(t, _tag(self._k, chunk)):
            return RecvResult(False, self.index, "continuity broken (winding out of step)")
        self._k = _advance(self._k)
        i = self.index
        self.index += 1
        return RecvResult(True, i, "ok")


def transfer(seed: bytes, chunks: list[bytes]) -> list[tuple[bytes, bytes]]:
    s = RatchetSender(seed)
    return [s.send(c) for c in chunks]

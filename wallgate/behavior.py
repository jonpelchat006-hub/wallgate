"""Three behavioral detectors: watch how a client behaves once past the gate.

The cryptographic layers (work wall, signature, ratchet) stop forging, replay
and the fast grab, but not a holder of a real key. These three soft detectors
watch for the attacker who behaves wrong, each on a different axis:

  BreadthDetector     - how MUCH / how broad a session is (the smash-and-grab).
  SensitivityDetector - WHAT it takes, weighted by sensitivity (the slow, all-
                        restricted pull that stays narrow).
  PathDetector        - the ORDER: do the steps follow the real workflow graph,
                        or jump around like random forms (padding/camouflage).

All three are probabilistic. They produce a score and a flag at a chosen false-
alarm rate; a flag should raise friction (step-up auth, rotate the key, alert),
not hard-block, because each carries a false-alarm cost on unusual-but-real
behavior. The residual case none of them catches is a patient attacker who has
learned the real workflow and walks a normal path under a stolen identity; the
leak budget's hard cap on total bits out is the backstop for that.
"""
from __future__ import annotations

import math
import statistics
from collections import defaultdict


def _threshold(samples: list[float], false_alarm: float, high_is_bad: bool) -> float:
    s = sorted(samples)
    if high_is_bad:
        return s[min(len(s) - 1, int((1 - false_alarm) * len(s)))]
    return s[max(0, int(false_alarm * len(s)))]


class BreadthDetector:
    """Flag sessions far broader than this client usually makes."""

    def __init__(self, false_alarm: float = 0.05):
        self.false_alarm = false_alarm
        self.seen: set = set()
        self.mean = 0.0
        self.sd = 1.0
        self._thr = math.inf

    def fit(self, sessions: list[list[str]]) -> "BreadthDetector":
        sizes = []
        for s in sessions:
            self.seen |= set(s)
            sizes.append(len(set(s)))
        self.mean = statistics.mean(sizes) if sizes else 0.0
        self.sd = max(0.5, statistics.pstdev(sizes)) if len(sizes) > 1 else 1.0
        self._thr = _threshold([self.score(s) for s in sessions], self.false_alarm, True)
        return self

    def score(self, session: list[str]) -> float:
        cols = set(session)
        novel = len(cols - self.seen) / max(1, len(cols))
        breadth = (len(cols) - self.mean) / self.sd
        return 1.5 * novel + 0.6 * max(0.0, breadth)

    def flagged(self, session: list[str]) -> bool:
        return self.score(session) > self._thr


class SensitivityDetector:
    """Flag sessions whose average sensitivity is far above normal."""

    def __init__(self, sensitivity: dict[str, float], false_alarm: float = 0.05):
        self.sens = sensitivity
        self.false_alarm = false_alarm
        self._thr = math.inf

    def score(self, session: list[str]) -> float:
        if not session:
            return 0.0
        return sum(self.sens.get(c, 0.0) for c in session) / len(session)

    def fit(self, sessions: list[list[str]]) -> "SensitivityDetector":
        self._thr = _threshold([self.score(s) for s in sessions], self.false_alarm, True)
        return self

    def flagged(self, session: list[str]) -> bool:
        return self.score(session) > self._thr


class PathDetector:
    """Flag sessions whose step-to-step moves don't follow the workflow graph."""

    def __init__(self, false_alarm: float = 0.05, floor: float = 1e-4):
        self.false_alarm = false_alarm
        self.floor = floor
        self.P: dict[str, dict[str, float]] = {}
        self._thr = -math.inf

    def fit(self, sessions: list[list[str]]) -> "PathDetector":
        counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for s in sessions:
            for a, b in zip(s, s[1:]):
                counts[a][b] += 1
        self.P = {a: {b: n / sum(d.values()) for b, n in d.items()} for a, d in counts.items()}
        self._thr = _threshold([self.score(s) for s in sessions], self.false_alarm, False)
        return self

    def score(self, session: list[str]) -> float:
        lp = [math.log(self.P.get(a, {}).get(b, self.floor)) for a, b in zip(session, session[1:])]
        return sum(lp) / len(lp) if lp else 0.0

    def flagged(self, session: list[str]) -> bool:
        return self.score(session) < self._thr


class BehaviorMonitor:
    """Run the three detectors together; a session is suspicious if any fires."""

    def __init__(self, sensitivity: dict[str, float], false_alarm: float = 0.05):
        self.breadth = BreadthDetector(false_alarm)
        self.sensitivity = SensitivityDetector(sensitivity, false_alarm)
        self.path = PathDetector(false_alarm)

    def fit(self, sessions: list[list[str]]) -> "BehaviorMonitor":
        self.breadth.fit(sessions)
        self.sensitivity.fit(sessions)
        self.path.fit(sessions)
        return self

    def flags(self, session: list[str]) -> dict[str, bool]:
        return {"breadth": self.breadth.flagged(session),
                "sensitivity": self.sensitivity.flagged(session),
                "path": self.path.flagged(session)}

    def suspicious(self, session: list[str]) -> bool:
        return any(self.flags(session).values())

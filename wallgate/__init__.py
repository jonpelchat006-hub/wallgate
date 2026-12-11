"""wallgate: practical defenses built from the floor_flow P vs NP findings.

The pieces:
  - work_wall: proof-of-work gate whose price rises one bit per doubling of a
    client's request rate (Part 4: one doubling of work per bit of resolution).
  - leak_budget: caps how many bits of a secret any oracle can hand out before
    the secret rotates (Part 5: with a perfect yes/no reading, n plugs give n bits).
  - stagger: a SHA-256 layer chained into a scrypt layer; the cheap layer guards
    the costly check (Part 12: layers must differ in kind and be chained).
  - SporePricer: prices on where the rate is heading, not just where it is
    (the Spore derivative chain).
  - ratchet: a continuous winding (hash ratchet) that must stay in lock-step;
    order, continuity and transfer rate are enforced, speed buys nothing.
  - behavior: three soft detectors (breadth, sensitivity, path coherence) that
    watch for an attacker past the gate, down to the trained-insider residual.
  - lens_audit: checks a puzzle for a hidden linear lens before you trust it
    (Parts 10 and 13: XOR-SAT and 'salt' look hard to search but dissolve under
    elimination).
  - minefield: decoys only a rogue agent would look for (robots-disallowed,
    hidden from people), per-visitor canary credentials, a notice that tells
    agents to turn back, and a hash-chained evidence log with reports.
"""
from .work_wall import WorkWall, solve, leading_zero_bits
from .pressure import RatePricer, SporePricer
from .stagger import StaggeredWall, solve_staggered
from .ratchet import RatchetSender, RatchetReceiver, transfer
from .behavior import (BreadthDetector, SensitivityDetector, PathDetector,
                       BehaviorMonitor)
from .leak_budget import LeakBudget, Quantizer, RotatingSecret
from .lens_audit import linearity_test, LensReport
from .minefield import Minefield, EvidenceLog
from .shield import Tarpit, PoisonFeed, EpochRebase

__all__ = [
    "WorkWall", "solve", "leading_zero_bits", "RatePricer", "SporePricer",
    "StaggeredWall", "solve_staggered",
    "RatchetSender", "RatchetReceiver", "transfer",
    "BreadthDetector", "SensitivityDetector", "PathDetector", "BehaviorMonitor",
    "LeakBudget", "Quantizer", "RotatingSecret",
    "linearity_test", "LensReport", "Minefield", "EvidenceLog", "Tarpit", "PoisonFeed", "EpochRebase",
]

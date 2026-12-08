# wallgate

A small, dependency-free toolkit for making automated abuse expensive: proof-of-work
gates, adaptive pricing, memory-hard layers, information-leak budgets, a transfer
ratchet, behavioral anomaly detection, and a shortcut auditor. Python 3.10+, standard
library only. 35 tests, no third-party packages.

It is aimed at the kind of pressure a service gets from bots and automated agents:
scraping, credential stuffing, oracle-style probing of secrets, and smash-and-grab
data pulls.

## Install

No install. Clone or copy the folder and run it with Python 3.10 or newer.

```
python3 -m unittest discover -s tests   # 35 tests
python3 simulate.py                      # eight attack scenarios, ~ a few seconds
python3 demo_server.py                   # a login demo at http://127.0.0.1:8765
```

## What's in it

| Module | What it does |
| --- | --- |
| `work_wall.py` | Signed proof-of-work challenges. Cheap to check (one hash), costly to find (2^bits hashes). SHA-256 or memory-hard scrypt. Stateless challenges with a replay cache. |
| `pressure.py` | Prices each request in bits: +1 bit per doubling of a client's (and the whole service's) request rate, so a bot at k× the rate pays ~k² total. `SporePricer` also prices on how fast the rate is climbing, catching bursts while they arrive. |
| `stagger.py` | Two chained layers: a cheap SHA-256 layer guards a memory-hard scrypt layer, so junk answers can't force the expensive check. The layers add, they don't multiply. |
| `ratchet.py` | A hash ratchet for a transfer channel: order, continuity and rate are enforced; a drop, reorder, replay or skip is caught. One chunk per click, so speed buys an attacker nothing. |
| `behavior.py` | Three soft detectors for a client past the gate: breadth (smash-and-grab), sensitivity density (slow all-critical pulls), and path coherence (accesses that don't follow the real workflow). |
| `leak_budget.py` | Counts the bits handed out about a secret across all clients and rotates it before an extraction can finish. A quantizer coarsens answers so each leaks less. |
| `lens_audit.py` | Checks a puzzle for a hidden linear shortcut before you trust it as a wall (an affinity test). |
| `client/solve.js` | A browser-side solver for SHA-256 challenges (WebCrypto, no dependencies). |

## How to use the core gate

```python
from wallgate import WorkWall, RatePricer, solve

wall = WorkWall()          # server side; holds an HMAC secret
pricer = RatePricer()      # decides how hard each client's challenge should be

# issue a challenge, priced by how hard this client has been pushing
challenge = wall.issue(client_id="1.2.3.4", bits=pricer.price("1.2.3.4"))

# client solves it (expected 2**bits hashes); server checks in one hash
counter = solve(challenge)
verdict = wall.verify(challenge, "1.2.3.4", counter)
assert verdict.ok
```

## Design notes and honest limits

This is a prototype for study, not a hardened product. Client identity in the demo is
the IP address, all state is in memory, and nothing has been load-tested. Known limits,
spelled out rather than hidden:

- **A GPU computes SHA-256 cheaply**, so plain proof-of-work barely slows a well-funded
  attacker; the scrypt mode (16 MiB per attempt) is the one that bites, and the GPU gap
  for scrypt hasn't been measured here.
- **The behavior detectors are probabilistic.** They raise friction (step-up auth,
  rotate a key, alert), they don't hard-block, and three at a 5% false-alarm rate
  compound to about 9-10%.
- **A trained insider who has learned the real workflow evades the behavior layer.** The
  only backstop for that case is the leak budget's hard cap on total bits out.
- **Rate pricing makes legitimate users pay too during a fleet attack.**

The reasoning behind each piece, with measured results, is in the design write-up.

## License

MIT. See LICENSE.

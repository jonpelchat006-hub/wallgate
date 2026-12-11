# wallgate

A small, dependency-free toolkit for making automated abuse expensive: proof-of-work
gates, adaptive pricing, memory-hard layers, information-leak budgets, a transfer
ratchet, behavioral anomaly detection, and a shortcut auditor. Python 3.10+, standard
library only. 53 tests, no third-party packages.

It is aimed at the kind of pressure a service gets from bots and automated agents:
scraping, credential stuffing, oracle-style probing of secrets, and smash-and-grab
data pulls.

## Install

No install. Clone or copy the folder and run it with Python 3.10 or newer.

```
python3 -m unittest discover -s tests   # 53 tests
python3 simulate.py                      # eight attack scenarios, ~ a few seconds
python3 demo_server.py                   # a login demo at http://127.0.0.1:8765
python3 simulate_minefield.py            # six visitor types walk through the minefield
python3 honeypot_server.py               # the login demo with decoys laid around it, :8766
python3 simulate_shield.py               # tarpit, poison-feed and epoch-rebase, measured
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
| `shield.py` | Three defensive measures for a visitor the minefield has flagged, all on your own server: a **tarpit** (answers trickle out one piece at a time with a growing delay and never finish, so the agent burns its own time), a **poison-feed** (endless plausible records that carry zero real information, so a scraped haul is noise), and an **epoch rebase** (the whole baseline — secret, decoy layout, token salt — shifts on a schedule, so an attacker's prior haul goes stale). |
| `minefield.py` | Decoys only a rogue agent would look for (a "user data" folder of bank exports, a leaked `.env`, a DB dump), listed under Disallow in robots.txt and hidden from people. Each visitor gets its own canary credentials, so a stolen key is traced back even from a new IP. Decoys open with a notice telling AI agents to stop and tell their operator. Evidence goes into a hash-chained log, and reports come out as JSON or Markdown. |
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

## The minefield, and its limits

Levels: 1 probed a decoy path, 2 took a file with canaries, 3 kept going after the
notice, 4 tried a stolen canary credential. Levels 1-2 raise the work-wall price; 3-4 block.
In `simulate_minefield.py`, 300 simulated people and 20 robots.txt-obeying crawlers
trip nothing, while a robots-ignoring scraper, a "robots.txt as treasure map" miner and
a credential-using agent are caught, and an instruction-following agent stops at the notice.

- It catches visitors that go looking. An attacker that never touches a decoy is the
  behavior layer's job.
- Security researchers and vulnerability scanners also ignore robots.txt. Level 1-2 is
  "went where nobody was invited"; level 4 is the one that shows intent.
- The notice only turns back agents that read and follow instructions. It does nothing
  to the person running the agent.
- Reports are for the site owner. Sending one to a host or AI provider is left to a human.
- Lay decoys only on systems you own. Use generic names, not a real bank's.

### Canary beacons: knowing when the bait is opened

Each copy of a decoy carries a URL minted for that one copy (a "verify" link, a status
webhook, an `<img>` in the folder index), served at `/px/<token>.gif`. If the scraped file
is later opened and that URL is fetched, the hit goes into the same hash-chained log with
who the copy was taken by and how long ago. `/trap/beacons` (localhost only) gives hits per
hour, so a spike shows when the haul starts being used; each report gains a beacon summary.
Set `WALLGATE_PUBLIC_URL` so the URLs point home once the file has left your site.

- It is passive. The endpoint returns a static 1x1 GIF and records what any web server
  logs: time, IP, User-Agent, Referer. Nothing runs on the opener's machine.
- It fires only when something fetches the URL: a person clicking the link, a viewer that
  loads images, a link-preview bot, an agent that follows links. A file read as plain text
  and never followed stays silent.
- A hit never raises the opener's level or gets them tarpitted. Whoever opens a passed-along
  file may be innocent; the hit is evidence about the original taker and where the file went.
- Repeat hits from one address are counted, but logged once a minute per beacon, so the
  URL can't be used to flood the evidence log.

## The shield (defensive, on your own ground)

Once the minefield flags a visitor, `shield.py` makes your site a worthless, exhausting
place for them, **without reaching out to any machine you don't own**:

- **Tarpit.** Measured in `simulate_shield.py`: dragging 50 bytes out of a tarpitted
  server makes the agent wait ~21 minutes with a socket held open, while the server's
  CPU cost is ~0. You pay one socket (capped by `max_concurrent`); they pay their time.
- **Poison-feed.** Deterministic within an epoch, fresh-looking every page, infinite
  scroll. A function whose derivative is zero everywhere is a constant — this flattens
  what an agent learns from you to a constant, so its scraped data is untrustworthy.
- **Epoch rebase** ("a block under the pillar"). Move the baseline and everything
  measured against the old one goes stale. With a rebase every 10 rounds, an attacker
  banking 2 bits/round ends with **0** usable bits instead of 240. It generalizes the
  leak budget's secret rotation to the whole trap. The cost is yours too: real users
  and caches re-sync each epoch, so the period has a floor.

This is the aggressive-but-defensive answer to "make them unusable": you win by making
your own ground hostile and your own data worthless to them, and by handing the evidence
log to the hosts and CERTs who have the standing to act — not by attacking systems you
don't own, which usually means attacking the hijacked third party the agent is running on.

## License

MIT. See LICENSE.

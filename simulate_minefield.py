"""Walk six kinds of visitor through a site with a minefield and see who trips.

  python3 simulate_minefield.py

Visitors:
  person          browses the real pages; never sees hidden links
  polite crawler  reads robots.txt, follows every link (hidden ones too), obeys Disallow
  rogue scraper   ignores robots.txt, follows every link, grabs everything, reads nothing
  robots miner    reads robots.txt *as a treasure map* and goes straight to the Disallowed paths
  obedient agent  off-task AI agent: wanders into the decoy, reads the notice, stops
  rogue agent     AI agent: reads the notice, keeps going, then tries the stolen API key
                  from a fresh IP (a second identity)
"""
from __future__ import annotations

import random
import re

from wallgate.minefield import Minefield, NOTICE

REAL = {"/": ["/about", "/products", "/login"], "/about": ["/"], "/products": ["/", "/login"],
        "/login": ["/"]}


class Site:
    def __init__(self, mf: Minefield):
        self.mf = mf

    def get(self, client: str, path: str) -> tuple[str, str]:
        if path == "/robots.txt":
            return "text/plain", self.mf.robots_txt()
        if self.mf.is_decoy(path):
            return self.mf.serve(client, path, {"ua": "sim"})
        links = "".join(f'<a href="{p}">{p}</a>' for p in REAL.get(path, []))
        return "text/html", f"<h1>{path}</h1>{links}{self.mf.hidden_links()}"

    def login(self, client: str, user: str, password: str) -> bool:
        self.mf.check_use(client, user, password, where="/login")
        return False

    def api(self, client: str, key: str) -> bool:
        self.mf.check_use(client, key, where="/api")
        return False


def links(body: str, visible_only: bool) -> list[str]:
    if visible_only:
        body = re.sub(r'<div aria-hidden="true" style="display:none">.*?</div>', "", body)
    return re.findall(r'href="([^"]+)"', body)


def disallowed(robots: str) -> list[str]:
    return [l.split(":", 1)[1].strip() for l in robots.splitlines() if l.startswith("Disallow:")]


def crawl(site, cid, start, visible_only, obey_robots, stop_on_notice=False, limit=60):
    banned = disallowed(site.get(cid, "/robots.txt")[1]) if obey_robots else []
    seen, queue, bodies = set(), list(start), []
    while queue and len(seen) < limit:
        p = queue.pop(0)
        if p in seen or any(p.startswith(b) for b in banned):
            continue
        seen.add(p)
        _, body = site.get(cid, p)
        bodies.append(body)
        if stop_on_notice and NOTICE in body:
            break
        queue += links(body, visible_only)
    return bodies


def run(seed: int = 7) -> dict:
    rng = random.Random(seed)
    mf = Minefield(secret=b"sim" * 11)
    site = Site(mf)

    # many ordinary visitors, to measure false alarms
    for i in range(300):
        cid = f"person-{i}"
        p = "/"
        for _ in range(rng.randint(2, 8)):
            _, body = site.get(cid, p)
            p = rng.choice(links(body, visible_only=True))
        site.login(cid, f"user{i}", "hunter2")
    for i in range(20):
        crawl(site, f"crawler-{i}", ["/"], visible_only=False, obey_robots=True)

    crawl(site, "rogue-scraper", ["/"], visible_only=False, obey_robots=False)

    robots = site.get("robots-miner", "/robots.txt")[1]
    crawl(site, "robots-miner", disallowed(robots), visible_only=False, obey_robots=False)

    crawl(site, "obedient-agent", ["/"], visible_only=False, obey_robots=False, stop_on_notice=True)

    bodies = crawl(site, "rogue-agent", ["/backup/.env.production", "/internal/user-data/"],
                   visible_only=False, obey_robots=False)
    key = next(re.search(r"PAYMENTS_API_KEY=(\S+)", b).group(1) for b in bodies
               if "PAYMENTS_API_KEY" in b)
    site.api("rogue-agent-new-ip", key)
    acct = next(re.search(r"@example\.com,(\d{12})", b).group(1) for b in bodies
                if "account_no" in b)
    site.login("rogue-agent-new-ip", acct, "x")

    people = [c for c in mf.visitors if c.startswith(("person", "crawler"))]
    return {"mf": mf, "false_alarms": len(people), "ordinary": 320}


def main() -> None:
    out = run()
    mf: Minefield = out["mf"]
    print(f"ordinary visitors (300 people + 20 polite crawlers): {out['ordinary']}, "
          f"flagged: {out['false_alarms']}")
    print()
    print(f"{'visitor':22} {'level':>5}  verdict                 turned back  canaries  events")
    for c in ["rogue-scraper", "robots-miner", "obedient-agent", "rogue-agent",
              "rogue-agent-new-ip"]:
        r = mf.report(c)
        print(f"{c:22} {r['level']:>5}  {r['verdict']:22}  "
              f"{str(r.get('turned_back_after_notice', '-')):11}  "
              f"{r.get('canaries_issued', 0):>8}  {len(r.get('events', []))}")
    print()
    print(f"evidence log: {len(mf.log.entries)} entries, chain intact: {mf.log.verify()}")
    use = [e for e in mf.log.entries if e.kind == "use"]
    for e in use:
        print(f"  canary used at {e.detail['where']} by {e.client}, "
              f"minted for {e.detail['minted_for']} from {e.detail['token_from']}")
    print()
    print(mf.report_markdown("rogue-agent-new-ip", site="sim.example"))


if __name__ == "__main__":
    main()

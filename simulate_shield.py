"""Show the three defensive measures, all acting on the server's own ground.

  python3 simulate_shield.py
"""
from __future__ import annotations

from wallgate.shield import Tarpit, PoisonFeed, EpochRebase


def tarpit_demo() -> None:
    tp = Tarpit(chunk=1, base_delay=2.0, growth=1.3, max_delay=30.0, sleep=lambda s: None)
    print("TARPIT  one flagged client, 1 byte per round, delay 2s climbing to 30s cap")
    for r in (10, 50, 200):
        secs = tp.cost_to_attacker(r)
        print(f"  to drag {r:>3} bytes out of us, the agent waits {secs/60:6.1f} min "
              f"and holds a socket open the whole time; our CPU cost ~ 0")


def poison_demo() -> None:
    pf = PoisonFeed(b"epoch-A")
    print("\nPOISON  endless fake records; looks fresh every page, carries no real signal")
    page = pf.page("/internal/user-data/customers.csv", n=3)
    for row in page:
        print(f"    {row['name']:16} {row['email']:28} acct={row['account_no']} "
              f"bal={row['balance']}")
    print("  a scraper can pull /customers.csv?page=1..infinity and never hit the end")
    pf.rebase(b"epoch-B")
    print("  after a rebase the SAME page url returns entirely different rows:")
    print(f"    {pf.page('/internal/user-data/customers.csv', n=1)[0]['name']} "
          f"(epoch-A had {page[0]['name']})")


def rebase_demo() -> None:
    print("\nREBASE  'a block under the pillar' — move the baseline, old haul goes stale")
    for period in (10, 30, 120):
        r = EpochRebase.stale_bits(bank_rate=2.0, rounds=120, period_rounds=period)
        print(f"  rebase every {period:>3} rounds: attacker banks {r['no_rebase']:5.0f} bits "
              f"with no rebase, but ever holds at most {r['held_peak']:5.0f}, "
              f"final usable {r['final']:4.0f}")
    print("  (faster rebase = less they keep, but you re-sync real users more often)")


if __name__ == "__main__":
    tarpit_demo()
    poison_demo()
    rebase_demo()

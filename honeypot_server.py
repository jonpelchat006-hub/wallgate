"""The login demo with a minefield laid around it.

  python3 honeypot_server.py              # http://127.0.0.1:8766
  GET  /                  real page (with hidden decoy links in the markup)
  GET  /robots.txt        lists the decoy folders under Disallow
  GET  /internal/..., /backup/...   decoys: logged, canaries minted per visitor
  GET  /challenge         work-wall challenge; priced by rate + minefield level
  POST /login             checks the work, and checks every field for canaries
  GET  /api?key=...       a fake API that only exists to catch stolen keys
  GET  /px/<token>.gif    canary beacon baked into each decoy; a hit means the
                          scraped file was opened somewhere. Returns a 1x1 GIF.
  GET  /trap/reports      suspects as JSON (answers only to 127.0.0.1)
  GET  /trap/beacons      beacon hits per hour, for spotting a spike (127.0.0.1 only)
  GET  /trap/report?c=IP  one visitor's report as Markdown (127.0.0.1 only)

Set WALLGATE_PUBLIC_URL to the address the site is reached at (for example
https://example.org) so the beacon URLs in the decoys still point home after
the files leave the site. Evidence is appended to trap_log.jsonl next to this file. Run it on a machine
you own; the decoys are fake and the notice in them says so.
"""
from __future__ import annotations

import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from wallgate import WorkWall, RatePricer, Tarpit, PoisonFeed, EpochRebase
from wallgate.minefield import Minefield

HERE = Path(__file__).parent
WALL = WorkWall(ttl=120, max_bits=26)
PRICER = RatePricer(base_bits=12, max_bits=26)
PUBLIC_URL = os.environ.get("WALLGATE_PUBLIC_URL", "http://127.0.0.1:8766")
MINES = Minefield(log_path=str(HERE / "trap_log.jsonl"), beacon_base=PUBLIC_URL)
# A transparent 1x1 GIF: the whole beacon response. No script, no cookie, no redirect.
PIXEL = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01"
         b"\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")
USERS = {"demo": "correct horse battery staple"}

# The shield: everything here runs on this server only.
EPOCH = EpochRebase(period=3600.0)        # the baseline moves once an hour
POISON = PoisonFeed()
EPOCH.subscribe(POISON.rebase)            # each rebase re-salts the fake data
EPOCH.subscribe(lambda s: setattr(MINES, "secret", s))  # and the canary tokens
TARPIT = Tarpit(chunk=1, base_delay=2.0)  # 1 byte, 2 s and climbing, per flagged client


def _shielded(cid: str) -> bool:
    """A caught visitor (level 3+) is tarpitted + poisoned instead of cleanly blocked."""
    return MINES.level(cid) >= 3

PAGE = """<!doctype html><meta charset=utf-8><title>wallgate honeypot demo</title>
<body style="font:16px system-ui;max-width:36em;margin:3em auto">
<h1>Example Co. account login</h1>
<input id=u value=demo> <input id=p type=password value="correct horse battery staple">
<button onclick=go()>Log in</button><pre id=o></pre>%s
<script>%s
async function go(){
  const o=document.getElementById('o');
  const ch=await (await fetch('/challenge')).json();
  if(ch.error){o.textContent=ch.error;return}
  const counter=await wallgateSolve(ch);
  const r=await fetch('/login',{method:'POST',body:JSON.stringify({challenge:ch,counter,
    user:u.value,password:p.value})});
  o.textContent=await r.text();
}</script>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep the console for trap events
        pass

    def _send(self, code: int, body, ctype="application/json"):
        if isinstance(body, bytes):
            data = body
        else:
            data = body.encode() if isinstance(body, str) else json.dumps(body, indent=1).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "text" in ctype else ""))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _meta(self) -> dict:
        m = {"ua": self.headers.get("User-Agent", "")[:200]}
        if self.headers.get("Referer"):
            m["referer"] = self.headers["Referer"][:300]
        return m

    def _tarpit_poison(self, cid: str) -> None:
        """Stream endless zero-information data, a sliver at a time, slowly. Never
        finishes. Ties up only this one connection on our side."""
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        pages = POISON.infinite_scroll(self.path, n=50)
        try:
            for page in pages:
                blob = json.dumps(page).encode()
                for piece in TARPIT.drip(blob, max_rounds=len(blob)):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass  # the agent gave up; good

    def do_GET(self):
        cid = self.client_address[0]
        EPOCH.maybe_rebase()
        u = urlparse(self.path)
        if u.path.startswith("/trap/"):
            if cid != "127.0.0.1":
                return self._send(404, {"error": "not found"})
            if u.path == "/trap/reports":
                return self._send(200, MINES.suspects(min_level=1))
            if u.path == "/trap/beacons":
                return self._send(200, MINES.beacon_activity())
            if u.path == "/trap/report":
                c = parse_qs(u.query).get("c", [""])[0]
                return self._send(200, MINES.report_markdown(c, site=self.headers.get("Host", "")),
                                  "text/markdown")
        if MINES.is_beacon_path(u.path):
            # Checked before the shield: a beacon hit is a measurement, and the
            # opener may be someone the stolen file was passed to, not the taker.
            tok = MINES.beacon_token(u.path)
            if tok is None:
                return self._send(404, {"error": "not found"})
            owner = MINES.beacon(cid, tok, self._meta())
            print(f"[beacon] {cid} opened bait taken by {owner}")
            self.send_response(200)
            self.send_header("Content-Type", "image/gif")
            self.send_header("Content-Length", str(len(PIXEL)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return self.wfile.write(PIXEL)
        if u.path == "/robots.txt":
            return self._send(200, MINES.robots_txt(), "text/plain")
        if MINES.is_decoy(u.path):
            ctype, body = MINES.serve(cid, u.path, self._meta())
            print(f"[trap] {cid} level={MINES.level(cid)} {u.path}")
            return self._send(200, body, ctype)
        if _shielded(cid):
            print(f"[shield] {cid} tarpit+poison")
            return self._tarpit_poison(cid)
        if u.path == "/":
            js = (HERE / "client" / "solve.js").read_text()
            return self._send(200, PAGE % (MINES.hidden_links(), js), "text/html")
        if u.path == "/challenge":
            bits = min(26, PRICER.price(cid) + MINES.extra_bits(cid))
            return self._send(200, WALL.issue(cid, bits))
        if u.path == "/api":
            key = parse_qs(u.query).get("key", [""])[0] or self.headers.get("Authorization", "")
            if MINES.check_use(cid, key, where="/api"):
                print(f"[trap] {cid} USED a canary key")
            return self._send(401, {"error": "invalid key"})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        cid = self.client_address[0]
        if self.path != "/login":
            return self._send(404, {"error": "not found"})
        try:
            n = min(int(self.headers.get("Content-Length", 0)), 8192)
            req = json.loads(self.rfile.read(n))
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"error": "bad json"})
        user, pw = str(req.get("user", "")), str(req.get("password", ""))
        if MINES.check_use(cid, user, pw, where="/login"):
            print(f"[trap] {cid} USED a canary credential at /login")
            return self._send(401, {"ok": False})
        if _shielded(cid):
            return self._tarpit_poison(cid)
        v = WALL.verify(req.get("challenge") or {}, cid, req.get("counter", -1))
        if not v.ok:
            return self._send(403, {"error": f"work wall: {v.reason}"})
        good = USERS.get(user)
        ok = good is not None and secrets.compare_digest(good, pw)
        return self._send(200 if ok else 401, {"ok": ok})


def make_server(port: int = 8766) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), H)


if __name__ == "__main__":
    print("wallgate honeypot demo on http://127.0.0.1:8766  (reports: /trap/reports)")
    make_server().serve_forever()

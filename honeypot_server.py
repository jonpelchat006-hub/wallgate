"""The login demo with a minefield laid around it.

  python3 honeypot_server.py              # http://127.0.0.1:8766
  GET  /                  real page (with hidden decoy links in the markup)
  GET  /robots.txt        lists the decoy folders under Disallow
  GET  /internal/..., /backup/...   decoys: logged, canaries minted per visitor
  GET  /challenge         work-wall challenge; priced by rate + minefield level
  POST /login             checks the work, and checks every field for canaries
  GET  /api?key=...       a fake API that only exists to catch stolen keys
  GET  /trap/reports      suspects as JSON (answers only to 127.0.0.1)
  GET  /trap/report?c=IP  one visitor's report as Markdown (127.0.0.1 only)

Evidence is appended to trap_log.jsonl next to this file. Run it on a machine
you own; the decoys are fake and the notice in them says so.
"""
from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from wallgate import WorkWall, RatePricer
from wallgate.minefield import Minefield

HERE = Path(__file__).parent
WALL = WorkWall(ttl=120, max_bits=26)
PRICER = RatePricer(base_bits=12, max_bits=26)
MINES = Minefield(log_path=str(HERE / "trap_log.jsonl"))
USERS = {"demo": "correct horse battery staple"}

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
        data = body.encode() if isinstance(body, str) else json.dumps(body, indent=1).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "text" in ctype else ""))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _meta(self) -> dict:
        return {"ua": self.headers.get("User-Agent", "")[:200]}

    def do_GET(self):
        cid = self.client_address[0]
        u = urlparse(self.path)
        if u.path.startswith("/trap/"):
            if cid != "127.0.0.1":
                return self._send(404, {"error": "not found"})
            if u.path == "/trap/reports":
                return self._send(200, MINES.suspects(min_level=1))
            if u.path == "/trap/report":
                c = parse_qs(u.query).get("c", [""])[0]
                return self._send(200, MINES.report_markdown(c, site=self.headers.get("Host", "")),
                                  "text/markdown")
        if u.path == "/robots.txt":
            return self._send(200, MINES.robots_txt(), "text/plain")
        if MINES.is_decoy(u.path):
            ctype, body = MINES.serve(cid, u.path, self._meta())
            print(f"[trap] {cid} level={MINES.level(cid)} {u.path}")
            return self._send(200, body, ctype)
        if MINES.blocked(cid):
            return self._send(403, {"error": "blocked"})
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
        if MINES.blocked(cid):
            return self._send(403, {"error": "blocked"})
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

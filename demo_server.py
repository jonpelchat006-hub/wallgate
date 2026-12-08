"""Tiny demo: a login endpoint behind the work wall and a leak budget.

  python3 demo_server.py            # http://127.0.0.1:8765
  GET  /                -> page that solves in the browser and logs in
  GET  /challenge       -> signed challenge, priced by request rate
  POST /login           -> {"challenge":..., "counter":..., "user":..., "password":...}

Client identity here is the remote IP; behind a proxy use a trusted header.
Do not run this as-is in production: it is a demonstration of the pieces.
"""
from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wallgate import WorkWall, RatePricer

WALL = WorkWall(ttl=120, max_bits=26)
PRICER = RatePricer(base_bits=14, max_bits=26)
USERS = {"demo": "correct horse battery staple"}
FAILS: dict[str, int] = {}
FAIL_CAP = 5   # per-user wrong guesses before lockout: a leak budget on a secret we can't rotate

PAGE = """<!doctype html><meta charset=utf-8><title>wallgate demo</title>
<body style="font:16px system-ui;max-width:36em;margin:3em auto">
<h1>wallgate demo login</h1>
<input id=u value=demo> <input id=p type=password value="correct horse battery staple">
<button onclick=go()>Log in</button><pre id=o></pre>
<script>%s
async function go(){
  const o=document.getElementById('o');
  const ch=await (await fetch('/challenge')).json();
  o.textContent='solving '+ch.bits+' bits...'; const t=performance.now();
  const counter=await wallgateSolve(ch);
  const r=await fetch('/login',{method:'POST',body:JSON.stringify({challenge:ch,counter,
    user:u.value,password:p.value})});
  o.textContent=`solved in ${((performance.now()-t)/1000).toFixed(2)}s\\n`+await r.text();
}</script>"""


class H(BaseHTTPRequestHandler):
    def _send(self, code: int, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        cid = self.client_address[0]
        if self.path == "/":
            js = (Path(__file__).parent / "client" / "solve.js").read_text()
            return self._send(200, PAGE % js, "text/html; charset=utf-8")
        if self.path == "/challenge":
            return self._send(200, WALL.issue(cid, PRICER.price(cid)))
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
        v = WALL.verify(req.get("challenge") or {}, cid, req.get("counter", -1))
        if not v.ok:
            return self._send(403, {"error": f"work wall: {v.reason}"})
        user = str(req.get("user", ""))
        if FAILS.get(user, 0) >= FAIL_CAP:
            return self._send(429, {"error": "locked"})
        good = USERS.get(user)
        if good is not None and secrets.compare_digest(good, str(req.get("password", ""))):
            FAILS.pop(user, None)
            return self._send(200, {"ok": True})
        FAILS[user] = FAILS.get(user, 0) + 1
        return self._send(401, {"ok": False})


if __name__ == "__main__":
    print("wallgate demo on http://127.0.0.1:8765")
    ThreadingHTTPServer(("127.0.0.1", 8765), H).serve_forever()

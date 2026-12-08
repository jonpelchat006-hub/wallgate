// Browser solver for wallgate sha256 challenges (WebCrypto; no dependencies).
// scrypt challenges need a JS scrypt library and are not handled here.
async function wallgateSolve(ch) {
  if ((ch.alg || "sha256") !== "sha256") throw new Error("only sha256 in this client");
  const prefix = `wallgate/v1|${ch.alg || "sha256"}|${ch.nonce}|${ch.bits}|${ch.exp}|${ch.sig}|`;
  const enc = new TextEncoder();
  const full = Math.floor(ch.bits / 8), rem = ch.bits % 8;
  for (let c = 0; ; c++) {
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(prefix + c)));
    let ok = true;
    for (let i = 0; i < full; i++) if (d[i] !== 0) { ok = false; break; }
    if (ok && rem && (d[full] >> (8 - rem)) !== 0) ok = false;
    if (ok) return c;
  }
}

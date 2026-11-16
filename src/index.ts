import { Hono } from "hono";
import { DurableObject } from "cloudflare:workers";

type Env = {
  Bindings: {
    BUCKET: R2Bucket;
    BOOT_TOKEN: string; // wrangler secret; bearer for every write and for /state
    TOTP_SECRET?: string; // wrangler secret; base32 TOTP seed. Unset/short => OTP path always rejects
    OTP_GUARD: DurableObjectNamespace<OtpGuard>; // single global instance: replay + lockout state
  };
};

const MAX_BUNDLE = 5 * 1024 * 1024; // secrets.age
const MAX_SCRIPT = 512 * 1024; // bootstrap.sh
const MAX_STATE = 64 * 1024; // state json
const RATE_LIMIT = 30; // public GETs per IP per window
const RATE_WINDOW_MS = 60_000;
const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

const app = new Hono<Env>();

// ---- helpers ---------------------------------------------------------------

const enc = new TextEncoder();

/** Constant-time bearer check (hash both sides so lengths never leak). */
async function tokenOk(header: string | undefined, expected: string | undefined): Promise<boolean> {
  if (!expected || expected.length < 16 || !header?.startsWith("Bearer ")) return false;
  const given = header.slice(7);
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(given)),
    crypto.subtle.digest("SHA-256", enc.encode(expected)),
  ]);
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

// Best-effort per-isolate limiter. Real enforcement: add a Cloudflare WAF rate
// limiting rule on boot.levantarlabs.com (see README).
const hits = new Map<string, { n: number; reset: number }>();
function rateLimited(ip: string): boolean {
  const now = Date.now();
  if (hits.size > 5000) for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
  const e = hits.get(ip);
  if (!e || e.reset < now) {
    hits.set(ip, { n: 1, reset: now + RATE_WINDOW_MS });
    return false;
  }
  return ++e.n > RATE_LIMIT;
}

const noStore = { "Cache-Control": "no-store" };

// ---- TOTP (RFC 6238, HMAC-SHA1, 30 s, 6 digits) ----------------------------

const TOTP_STEP_S = 30;
const TOTP_MIN_SEED_BYTES = 10; // 80 bits; anything shorter is treated as unset

function base32Decode(s: string): Uint8Array | null {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = s.replace(/[\s=-]/g, "").toUpperCase();
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const i = alphabet.indexOf(ch);
    if (i < 0) return null;
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function hotp(key: CryptoKey, counter: number): Promise<string> {
  const msg = new ArrayBuffer(8);
  const dv = new DataView(msg);
  dv.setUint32(0, Math.floor(counter / 0x100000000));
  dv.setUint32(4, counter >>> 0);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[19] & 0x0f;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

/**
 * Returns the time-step the code matches (current step +-1), or null.
 * Compares against all three steps without early exit; a missing or short seed
 * never matches (fail closed).
 */
async function totpMatch(code: string, seedB32: string | undefined, nowMs = Date.now()): Promise<number | null> {
  const seed = seedB32 ? base32Decode(seedB32) : null;
  if (!seed || seed.length < TOTP_MIN_SEED_BYTES || !/^\d{6}$/.test(code)) return null;
  const key = await crypto.subtle.importKey("raw", seed, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const now = Math.floor(nowMs / 1000 / TOTP_STEP_S);
  let matched: number | null = null;
  for (const step of [now - 1, now, now + 1]) {
    const want = enc.encode(await hotp(key, step));
    const got = enc.encode(code);
    let diff = 0;
    for (let i = 0; i < want.length; i++) diff |= want[i] ^ got[i];
    if (diff === 0) matched = step;
  }
  return matched;
}

// ---- OtpGuard: global replay + lockout state -------------------------------

const MAX_FAILS = 10;
const FAIL_WINDOW_MS = 3_600_000;

export type OtpVerdict = { status: "ok" | "invalid" | "locked"; retryAfter?: number };

export class OtpGuard extends DurableObject<Record<string, never>> {
  constructor(ctx: DurableObjectState, env: Record<string, never>) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS fails (ts INTEGER NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL)");
  }

  private get(k: string): number {
    const r = this.ctx.storage.sql.exec("SELECT v FROM kv WHERE k = ?", k).toArray();
    return r.length ? (r[0].v as number) : 0;
  }
  private set(k: string, v: number) {
    this.ctx.storage.sql.exec("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, v);
  }

  /** matchedStep: time-step the presented code matched, or null if it matched none. */
  async attempt(matchedStep: number | null): Promise<OtpVerdict> {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const lockedUntil = this.get("locked_until");
    if (lockedUntil > now) return { status: "locked", retryAfter: Math.ceil((lockedUntil - now) / 1000) };

    if (matchedStep !== null && matchedStep > this.get("last_step")) {
      this.set("last_step", matchedStep);
      return { status: "ok" };
    }

    // wrong code, or a replayed/older step: both count as a failure
    sql.exec("DELETE FROM fails WHERE ts < ?", now - FAIL_WINDOW_MS);
    sql.exec("INSERT INTO fails (ts) VALUES (?)", now);
    const n = sql.exec("SELECT COUNT(*) AS n FROM fails").one().n as number;
    if (n >= MAX_FAILS) {
      this.set("locked_until", now + FAIL_WINDOW_MS);
      sql.exec("DELETE FROM fails");
    }
    return { status: "invalid" };
  }
}

// ---- auth + limits middleware ---------------------------------------------

// Default-deny: only these exact GET/HEAD paths are public. Everything else
// (every write, /state/*, unknown paths, any other method) needs the bearer.
// Hono serves HEAD through the GET handlers, so HEAD must follow the same rule.
const PUBLIC_PATHS = new Set(["/", "/bootstrap.sh"]);

app.use("*", async (c, next) => {
  const isRead = c.req.method === "GET" || c.req.method === "HEAD";
  const isPublic = isRead && PUBLIC_PATHS.has(c.req.path);

  if (isRead && c.req.path === "/secrets.age") {
    // Bearer (trusted machine) always works and is never affected by the OTP lock.
    if (!(await tokenOk(c.req.header("Authorization"), c.env.BOOT_TOKEN))) {
      const code = c.req.header("X-Boot-OTP");
      if (!code) return c.text("code required\n", 401, noStore);
      const step = await totpMatch(code.trim(), c.env.TOTP_SECRET);
      if (!c.env.TOTP_SECRET) return c.text("invalid code\n", 401, noStore);
      const v = await c.env.OTP_GUARD.get(c.env.OTP_GUARD.idFromName("global")).attempt(step);
      if (v.status === "locked") return c.text("locked\n", 429, { "Retry-After": String(v.retryAfter ?? 3600), ...noStore });
      if (v.status !== "ok") return c.text("invalid code\n", 401, noStore);
    }
  } else if (isPublic) {
    const ip = c.req.header("CF-Connecting-IP") ?? "local";
    if (rateLimited(ip)) return c.text("rate limited\n", 429, { "Retry-After": "60", ...noStore });
  } else if (!(await tokenOk(c.req.header("Authorization"), c.env.BOOT_TOKEN))) {
    return c.text("unauthorized\n", 401, { "WWW-Authenticate": "Bearer", ...noStore });
  }
  await next();
});

// ---- public reads ----------------------------------------------------------

async function serveObject(c: any, key: string, type: string) {
  const obj = await c.env.BUCKET.get(key);
  if (!obj) return c.text("not found\n", 404, noStore);
  return new Response(obj.body, { headers: { "Content-Type": type, ...noStore } });
}

app.get("/", (c) => serveObject(c, "bootstrap.sh", "text/x-shellscript; charset=utf-8"));
app.get("/bootstrap.sh", (c) => serveObject(c, "bootstrap.sh", "text/x-shellscript; charset=utf-8"));
app.get("/secrets.age", (c) => serveObject(c, "secrets.age", "application/octet-stream"));

// ---- bearer writes ---------------------------------------------------------

async function putBounded(c: any, key: string, max: number, type: string) {
  const len = Number(c.req.header("Content-Length") ?? "0");
  if (len > max) return c.text("too large\n", 413, noStore);
  const body = await c.req.arrayBuffer();
  if (body.byteLength === 0) return c.text("empty body\n", 400, noStore);
  if (body.byteLength > max) return c.text("too large\n", 413, noStore);
  await c.env.BUCKET.put(key, body, { httpMetadata: { contentType: type } });
  return c.json({ ok: true, key, bytes: body.byteLength }, 201, noStore);
}

app.put("/secrets.age", (c) => putBounded(c, "secrets.age", MAX_BUNDLE, "application/octet-stream"));
app.put("/bootstrap.sh", (c) => putBounded(c, "bootstrap.sh", MAX_SCRIPT, "text/x-shellscript"));

// ---- small per-machine state ----------------------------------------------

function stateKey(machine: string, key: string): string | null {
  return NAME_RE.test(machine) && NAME_RE.test(key) ? `state/${machine}/${key}.json` : null;
}

app.get("/state/:machine/:key", async (c) => {
  const k = stateKey(c.req.param("machine"), c.req.param("key"));
  if (!k) return c.text("bad name\n", 400, noStore);
  const obj = await c.env.BUCKET.get(k);
  if (!obj) return c.text("not found\n", 404, noStore);
  return new Response(obj.body, { headers: { "Content-Type": "application/json", ...noStore } });
});

app.put("/state/:machine/:key", async (c) => {
  const k = stateKey(c.req.param("machine"), c.req.param("key"));
  if (!k) return c.text("bad name\n", 400, noStore);
  const text = await c.req.text();
  if (text.length > MAX_STATE) return c.text("too large\n", 413, noStore);
  try {
    JSON.parse(text);
  } catch {
    return c.text("body must be JSON\n", 400, noStore);
  }
  await c.env.BUCKET.put(k, text, { httpMetadata: { contentType: "application/json" } });
  return c.json({ ok: true, key: k }, 201, noStore);
});

app.notFound((c) => c.text("not found\n", 404, noStore));

export default app;

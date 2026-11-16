import { Hono } from "hono";
import { DurableObject } from "cloudflare:workers";
import { clientKey } from "./clientkey";

export { clientKey };

type Env = {
  Bindings: {
    BUCKET: R2Bucket;
    BOOT_TOKEN: string; // wrangler secret; bearer for every write and for /state
    TOTP_SECRET?: string; // wrangler secret; base32 TOTP seed. Unset/short => OTP path always rejects
    OTP_GUARD: DurableObjectNamespace<OtpGuard>; // single global instance: replay + per-IP/global lockout state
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
const TOTP_WINDOW_STEPS = [-1, 0]; // accepted step offsets relative to the server's current step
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
 * Returns the time-step the code matches, or null. Only the current and the
 * previous step are accepted (a code is at most 60 s old); a future step is
 * rejected because the server clock is the authority. Compares against both
 * steps without early exit; a missing or short seed never matches (fail closed).
 */
async function totpMatch(code: string, seedB32: string | undefined, nowMs = Date.now()): Promise<number | null> {
  const seed = seedB32 ? base32Decode(seedB32) : null;
  if (!seed || seed.length < TOTP_MIN_SEED_BYTES || !/^\d{6}$/.test(code)) return null;
  const key = await crypto.subtle.importKey("raw", seed, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const now = Math.floor(nowMs / 1000 / TOTP_STEP_S);
  let matched: number | null = null;
  for (const step of TOTP_WINDOW_STEPS.map((d) => now + d)) {
    const want = enc.encode(await hotp(key, step));
    const got = enc.encode(code);
    let diff = 0;
    for (let i = 0; i < want.length; i++) diff |= want[i] ^ got[i];
    if (diff === 0) matched = step;
  }
  return matched;
}

// ---- backup phrases (single-use alternative to the TOTP code) ---------------

const MAX_OTP_HEADER = 100;
const MAX_BACKUP_CODES = 20;
const MAX_BACKUP_BODY = 8 * 1024;

/** trim, lower-case, collapse runs of space/underscore/hyphen to one "-". */
function normalizePhrase(s: string): string {
  return s.trim().toLowerCase().replace(/[ _-]+/g, "-");
}
/** Normalised phrase if it is exactly 6 words of [a-z]{2,12}, else null. */
function parsePhrase(s: string): string | null {
  const p = normalizePhrase(s);
  return /^[a-z]{2,12}(-[a-z]{2,12}){5}$/.test(p) ? p : null;
}
const toHex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
/** lower-case hex SHA-256 of UTF-8 `saltHex + ":" + normalizedPhrase` */
async function phraseHash(saltHex: string, phrase: string): Promise<string> {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(`${saltHex}:${phrase}`)));
}
function ctEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// ---- OtpGuard: replay + per-client and global lockout state -----------------

// Failures are tracked per client key (clientKey(): IPv6 -> /64, IPv4 -> /32) so
// one attacker address cannot lock out everyone, and rotating inside a /64
// cannot reset the counter. Two global caps are the brute-force backstop:
// 20 failed codes per rolling hour and 100 per rolling 24 h across all clients,
// i.e. at most ~100 guesses/day against ~1e6 codes with 2 valid per window
// (~0.03%/day). Trade-off: a distributed attacker can lock the code path for
// new-machine installs until the window clears; trusted machines use the bearer.
const MAX_FAILS_PER_KEY = 5; // per client key per rolling hour
const MAX_FAILS_HOUR = 20; // global, rolling hour
const MAX_FAILS_DAY = 100; // global, rolling 24 h
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const MAX_TRACKED_IPS = 5000;

export type OtpCredential = { kind: "totp"; step: number | null } | { kind: "phrase"; phrase: string };
export type OtpVerdict = { status: "ok" | "invalid" | "locked"; retryAfter?: number };

export class OtpGuard extends DurableObject<Record<string, never>> {
  constructor(ctx: DurableObjectState, env: Record<string, never>) {
    super(ctx, env);
    const sql = ctx.storage.sql;
    sql.exec("CREATE TABLE IF NOT EXISTS fails (ts INTEGER NOT NULL)"); // global failures, kept 24 h
    sql.exec("CREATE TABLE IF NOT EXISTS ip_fails (ip TEXT NOT NULL, ts INTEGER NOT NULL)");
    sql.exec("CREATE INDEX IF NOT EXISTS ip_fails_ip ON ip_fails (ip)");
    sql.exec("CREATE TABLE IF NOT EXISTS ip_locks (ip TEXT PRIMARY KEY, until INTEGER NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS backup_codes (salt TEXT, hash TEXT, used_at INTEGER NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL)");
  }

  private get(k: string): number {
    const r = this.ctx.storage.sql.exec("SELECT v FROM kv WHERE k = ?", k).toArray();
    return r.length ? (r[0].v as number) : 0;
  }
  private set(k: string, v: number) {
    this.ctx.storage.sql.exec("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, v);
  }

  private prune(now: number) {
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM fails WHERE ts < ?", now - DAY_MS);
    sql.exec("DELETE FROM ip_fails WHERE ts < ?", now - HOUR_MS);
    sql.exec("DELETE FROM ip_locks WHERE until <= ?", now);
    // hard cap on tracked IPs: evict the least recently failing ones
    const n = sql.exec("SELECT COUNT(DISTINCT ip) AS n FROM ip_fails").one().n as number;
    if (n > MAX_TRACKED_IPS) {
      sql.exec(
        "DELETE FROM ip_fails WHERE ip IN (SELECT ip FROM ip_fails GROUP BY ip ORDER BY MAX(ts) ASC LIMIT ?)",
        n - MAX_TRACKED_IPS,
      );
    }
    const l = sql.exec("SELECT COUNT(*) AS n FROM ip_locks").one().n as number;
    if (l > MAX_TRACKED_IPS) {
      sql.exec("DELETE FROM ip_locks WHERE ip IN (SELECT ip FROM ip_locks ORDER BY until ASC LIMIT ?)", l - MAX_TRACKED_IPS);
    }
  }

  /** Read-only diagnostics. Never exposes client keys, codes or the seed. */
  async status(): Promise<{
    lastAcceptedStep: number | null;
    globalFailsLastHour: number;
    globalFailsLast24h: number;
    globalLockedUntilIso: string | null;
    lockedClientCount: number;
    trackedClientCount: number;
    backupCodesTotal: number;
    backupCodesRemaining: number;
  }> {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const n = (q: string, ...a: number[]) => sql.exec(q, ...a).one().n as number;
    const last = this.get("last_step");
    const until = this.get("locked_until");
    return {
      lastAcceptedStep: last > 0 ? last : null,
      globalFailsLastHour: n("SELECT COUNT(*) AS n FROM fails WHERE ts >= ?", now - HOUR_MS),
      globalFailsLast24h: n("SELECT COUNT(*) AS n FROM fails WHERE ts >= ?", now - DAY_MS),
      globalLockedUntilIso: until > now ? new Date(until).toISOString() : null,
      lockedClientCount: n("SELECT COUNT(*) AS n FROM ip_locks WHERE until > ?", now),
      trackedClientCount: n(
        "SELECT COUNT(*) AS n FROM (SELECT ip FROM ip_fails WHERE ts >= ? UNION SELECT ip FROM ip_locks WHERE until > ?)",
        now - HOUR_MS,
        now,
      ),
      backupCodesTotal: n("SELECT COUNT(*) AS n FROM backup_codes"),
      backupCodesRemaining: n("SELECT COUNT(*) AS n FROM backup_codes WHERE used_at IS NULL"),
    };
  }

  /** Replaces ALL backup rows (clears used flags). Input is pre-validated by the caller; only hashes are stored. */
  async setBackupCodes(codes: { salt: string; hash: string }[]): Promise<number> {
    const sql = this.ctx.storage.sql;
    this.ctx.storage.transactionSync(() => {
      sql.exec("DELETE FROM backup_codes");
      for (const c of codes) sql.exec("INSERT INTO backup_codes (salt, hash, used_at) VALUES (?, ?, NULL)", c.salt, c.hash);
    });
    return codes.length;
  }

  /** Checks every unused row (no early exit); burns the match atomically. Fails closed with no rows. */
  private async phraseOk(phrase: string, now: number): Promise<boolean> {
    const sql = this.ctx.storage.sql;
    const rows = sql
      .exec("SELECT rowid AS id, salt, hash FROM backup_codes WHERE used_at IS NULL LIMIT ?", MAX_BACKUP_CODES)
      .toArray();
    let hit: number | null = null;
    for (const r of rows) {
      const h = await phraseHash(r.salt as string, phrase);
      if (ctEqualStr(h, r.hash as string)) hit = r.id as number;
    }
    if (hit === null) return false;
    // atomic burn: only one concurrent request can flip used_at from NULL
    return sql.exec("UPDATE backup_codes SET used_at = ? WHERE rowid = ? AND used_at IS NULL", now, hit).rowsWritten === 1;
  }

  /** Self-lockout recovery: clears failures and locks, keeps last_step (replay protection). */
  async unlock(): Promise<{ globalFails: number; clientFails: number; clientLocks: number; globalLock: boolean }> {
    const sql = this.ctx.storage.sql;
    const n = (q: string) => sql.exec(q).one().n as number;
    const cleared = {
      globalFails: n("SELECT COUNT(*) AS n FROM fails"),
      clientFails: n("SELECT COUNT(*) AS n FROM ip_fails"),
      clientLocks: n("SELECT COUNT(*) AS n FROM ip_locks"),
      globalLock: this.get("locked_until") > Date.now(),
    };
    sql.exec("DELETE FROM fails");
    sql.exec("DELETE FROM ip_fails");
    sql.exec("DELETE FROM ip_locks");
    this.set("locked_until", 0);
    return cleared;
  }

  /** cred: TOTP step the code matched (or null), or a normalised backup phrase. ip: raw CF-Connecting-IP (normalised via clientKey). */
  async attempt(cred: OtpCredential, rawIp: string): Promise<OtpVerdict> {
    // Hashing awaits a non-storage promise, which does NOT hold the input gate, so
    // parallel guesses could all pass the lock check before any failure is recorded.
    // blockConcurrencyWhile makes lock check + verification + accounting one critical section.
    return this.ctx.blockConcurrencyWhile(() => this.attemptLocked(cred, rawIp));
  }

  private async attemptLocked(cred: OtpCredential, rawIp: string): Promise<OtpVerdict> {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const ip = clientKey(rawIp);
    this.prune(now);

    const globalUntil = this.get("locked_until");
    if (globalUntil > now) return { status: "locked", retryAfter: Math.ceil((globalUntil - now) / 1000) };
    const ipLock = sql.exec("SELECT until FROM ip_locks WHERE ip = ?", ip).toArray();
    if (ipLock.length) return { status: "locked", retryAfter: Math.ceil(((ipLock[0].until as number) - now) / 1000) };

    if (cred.kind === "totp") {
      if (cred.step !== null && cred.step > this.get("last_step")) {
        this.set("last_step", cred.step);
        return { status: "ok" };
      }
    } else if (await this.phraseOk(cred.phrase, now)) {
      return { status: "ok" };
    }

    // wrong code, replayed step, wrong or used phrase: all count as a failure
    sql.exec("INSERT INTO ip_fails (ip, ts) VALUES (?, ?)", ip, now);
    sql.exec("INSERT INTO fails (ts) VALUES (?)", now);
    const ipN = sql.exec("SELECT COUNT(*) AS n FROM ip_fails WHERE ip = ?", ip).one().n as number;
    if (ipN >= MAX_FAILS_PER_KEY) {
      sql.exec("INSERT OR REPLACE INTO ip_locks (ip, until) VALUES (?, ?)", ip, now + HOUR_MS);
      sql.exec("DELETE FROM ip_fails WHERE ip = ?", ip);
    }
    // global caps; rows stay (they age out) so the daily window keeps counting
    const hourN = sql.exec("SELECT COUNT(*) AS n FROM fails WHERE ts >= ?", now - HOUR_MS).one().n as number;
    const dayN = sql.exec("SELECT COUNT(*) AS n FROM fails").one().n as number;
    let until = 0;
    if (hourN >= MAX_FAILS_HOUR) until = now + HOUR_MS;
    if (dayN >= MAX_FAILS_DAY) {
      const oldest = sql.exec("SELECT MIN(ts) AS t FROM fails").one().t as number;
      until = Math.max(until, oldest + DAY_MS); // locked until the 24 h window clears
    }
    if (until > 0) this.set("locked_until", Math.max(until, this.get("locked_until")));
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
      if (code.length > MAX_OTP_HEADER) return c.text("invalid code\n", 401, noStore);
      let cred: OtpCredential;
      if (/^\d{6}$/.test(code.trim())) {
        if (!c.env.TOTP_SECRET) return c.text("invalid code\n", 401, noStore);
        cred = { kind: "totp", step: await totpMatch(code.trim(), c.env.TOTP_SECRET) };
      } else {
        const phrase = parsePhrase(code);
        if (!phrase) return c.text("invalid code\n", 401, noStore); // malformed: never touches the DB
        cred = { kind: "phrase", phrase };
      }
      const ip = c.req.header("CF-Connecting-IP") ?? "";
      const v = await c.env.OTP_GUARD.get(c.env.OTP_GUARD.idFromName("global")).attempt(cred, ip);
      if (v.status === "locked") return c.text("locked\n", 429, { "Retry-After": String(Math.min(v.retryAfter ?? 3600, 86_400)), ...noStore });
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

// ---- OTP diagnostics (bearer only via the default-deny middleware) ---------

const otpGuard = (c: any) => c.env.OTP_GUARD.get(c.env.OTP_GUARD.idFromName("global"));

app.get("/otp-status", async (c) => {
  const seed = c.env.TOTP_SECRET ? base32Decode(c.env.TOTP_SECRET) : null;
  const nowMs = Date.now();
  return c.json(
    {
      seedSet: !!c.env.TOTP_SECRET,
      seedBytes: seed ? seed.length : null,
      seedValid: !!seed && seed.length >= TOTP_MIN_SEED_BYTES,
      serverTimeIso: new Date(nowMs).toISOString(),
      serverUnixSeconds: Math.floor(nowMs / 1000),
      currentStep: Math.floor(nowMs / 1000 / TOTP_STEP_S),
      windowSteps: TOTP_WINDOW_STEPS,
      ...(await otpGuard(c).status()),
    },
    200,
    noStore,
  );
});

app.post("/otp-unlock", async (c) => c.json({ ok: true, cleared: await otpGuard(c).unlock() }, 200, noStore));

app.put("/otp-backup-codes", async (c) => {
  const len = Number(c.req.header("Content-Length") ?? "0");
  if (len > MAX_BACKUP_BODY) return c.text("too large\n", 413, noStore);
  const text = await c.req.text();
  if (enc.encode(text).byteLength > MAX_BACKUP_BODY) return c.text("too large\n", 413, noStore);
  let j: any;
  try {
    j = JSON.parse(text);
  } catch {
    return c.text("body must be JSON\n", 400, noStore);
  }
  const codes = j?.codes;
  const ok =
    j && typeof j === "object" && Array.isArray(codes) && codes.length <= MAX_BACKUP_CODES &&
    codes.every(
      (x: any) =>
        x && typeof x === "object" && typeof x.salt === "string" && /^[0-9a-f]{32}$/.test(x.salt) &&
        typeof x.hash === "string" && /^[0-9a-f]{64}$/.test(x.hash),
    );
  if (!ok) return c.text("bad codes\n", 400, noStore);
  const count = await otpGuard(c).setBackupCodes(codes.map((x: any) => ({ salt: x.salt, hash: x.hash })));
  return c.json({ ok: true, count }, 200, noStore);
});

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

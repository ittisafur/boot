// The stage-0 installer is compiled into the Worker, not stored in R2: replacing what a new machine pipes into `sh`
// needs a deploy (Cloudflare credentials), never the bearer or bucket write access.
import BOOTSTRAP_SH from "../../installer/bootstrap.sh";
import { Hono } from "hono";
import { DurableObject } from "cloudflare:workers";
import { SYNC_TAGS, type SyncReport, type SyncSetStatus, type RemoteStatus, type BrowseListResponse, type BrowsePutResponse, BROWSE_MAX_BYTES, type StoredSyncReport, type SyncStatusAck, type SyncHostsResponse, WebLoginResponse } from "@boot/api-types";
import { clientKey, base32Decode, TOTP_STEP_S, TOTP_WINDOW_STEPS, TOTP_MIN_SEED_BYTES, totpMatch, normalizePhrase, parsePhrase, phraseHash, ctEqualStr, pbkdf2Verify } from "@boot/otp";

export { clientKey };

type Env = {
  Bindings: {
    BUCKET: R2Bucket; // ittisafur-boot: secrets.age, state/<machine>/<key>.json, sync/<host>.json
    BROWSE: R2Bucket; // ittisafur-browse: age-encrypted browse index objects (ciphertext only)
    BOOT_TOKEN: string; // wrangler secret; bearer for every write and for /state
    WEB_PASSWORD_HASH?: string; // wrangler secret; pbkdf2-sha256$<iters>$<saltB64>$<hashB64>. Unset/malformed => /web-login always 401
    WEB_TOKEN?: string; // wrangler secret; scoped bearer for the web UI Worker (WEB_ROUTES only)
    TOTP_SECRET?: string; // wrangler secret; base32 TOTP seed. Unset/short => OTP path always rejects
    OTP_GUARD: DurableObjectNamespace<OtpGuard>; // single global instance: replay + per-IP/global lockout state
  };
};

const MAX_BUNDLE = 5 * 1024 * 1024; // secrets.age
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
// limiting rule on boot.ittisafur.com (see README).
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

// ---- backup phrases (single-use alternative to the TOTP code) ---------------

const MAX_OTP_HEADER = 100;
const MAX_BACKUP_CODES = 20;
const MAX_BACKUP_BODY = 8 * 1024;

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
  private async phraseOk(phrase: string, now: number, burn = true): Promise<boolean> {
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
    if (!burn) return true; // another factor already failed: do not spend the phrase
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
  async attempt(cred: OtpCredential, rawIp: string, otherFactorOk = true): Promise<OtpVerdict> {
    // Hashing awaits a non-storage promise, which does NOT hold the input gate, so
    // parallel guesses could all pass the lock check before any failure is recorded.
    // blockConcurrencyWhile makes lock check + verification + accounting one critical section.
    return this.ctx.blockConcurrencyWhile(() => this.attemptLocked(cred, rawIp, otherFactorOk));
  }

  private async attemptLocked(cred: OtpCredential, rawIp: string, otherFactorOk: boolean): Promise<OtpVerdict> {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const ip = clientKey(rawIp);
    this.prune(now);

    const globalUntil = this.get("locked_until");
    if (globalUntil > now) return { status: "locked", retryAfter: Math.ceil((globalUntil - now) / 1000) };
    const ipLock = sql.exec("SELECT until FROM ip_locks WHERE ip = ?", ip).toArray();
    if (ipLock.length) return { status: "locked", retryAfter: Math.ceil(((ipLock[0].until as number) - now) / 1000) };

    if (cred.kind === "totp") {
      if (cred.step !== null && cred.step > this.get("last_step") && otherFactorOk) {
        this.set("last_step", cred.step);
        return { status: "ok" };
      }
    } else if ((await this.phraseOk(cred.phrase, now, otherFactorOk)) && otherFactorOk) {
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
// Deliberately NOT here: POST /otp-unlock. Clearing the OTP locks removes the brute-force cap in front of
// /secrets.age, so only the full bearer (a trusted machine) may do it; a leaked WEB_TOKEN must not be able to.
const WEB_ROUTES = new Set(["GET /sync/hosts", "GET /otp-status", "POST /web-login"]);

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
  } else {
    const auth = c.req.header("Authorization");
    const full = await tokenOk(auth, c.env.BOOT_TOKEN);
    // The web UI Worker holds WEB_TOKEN, a scoped credential: only these routes, never secrets/state/backup-codes/publish.
    // GET only (never HEAD/PUT/DELETE): /browse list and /browse/<key> read.
    const webScoped =
      WEB_ROUTES.has(`${c.req.method} ${c.req.path}`) ||
      (c.req.method === "GET" && (c.req.path === "/browse" || c.req.path.startsWith("/browse/")));
    const web = !full && webScoped && (await tokenOk(auth, c.env.WEB_TOKEN));
    if (!full && !web) return c.text("unauthorized\n", 401, { "WWW-Authenticate": "Bearer", ...noStore });
  }
  await next();
});

// ---- public reads ----------------------------------------------------------

async function serveObject(c: any, key: string, type: string) {
  const obj = await c.env.BUCKET.get(key);
  if (!obj) return c.text("not found\n", 404, noStore);
  return new Response(obj.body, { headers: { "Content-Type": type, ...noStore } });
}

let bootstrapSha: Promise<string> | undefined; // computed once per isolate (no async work at global scope)
const sha256Hex = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
async function serveBootstrap(c: any) {
  bootstrapSha ??= sha256Hex(BOOTSTRAP_SH);
  return c.body(BOOTSTRAP_SH, 200, {
    "Content-Type": "text/x-shellscript; charset=utf-8",
    // Same bytes as apps/installer/bootstrap.sh at the deployed commit, so anyone can check it against the repo.
    "X-Bootstrap-SHA256": await bootstrapSha,
    ...noStore,
  });
}
app.get("/", serveBootstrap);
app.get("/bootstrap.sh", serveBootstrap);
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
app.put("/bootstrap.sh", (c) =>
  c.text("the installer is part of the Worker build; change apps/installer/bootstrap.sh and deploy\n", 405, { Allow: "GET, HEAD", ...noStore }),
);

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

// ---- web login: password + OTP, both always checked and counted -------------
// Bearer-only (default-deny middleware). The caller is the web Worker, so the
// end-user IP comes from X-Web-Client-IP, trusted only because of the bearer.

const MAX_LOGIN_BODY = 4 * 1024;
const MAX_PASSWORD_LEN = 1024;

app.post("/web-login", async (c) => {
  const fail = (status: 401 | 429, extra: Record<string, string> = {}) => {
    const body: WebLoginResponse = { ok: false };
    return c.json(body, status, { ...extra, ...noStore });
  };
  const buf = await c.req.arrayBuffer();
  if (buf.byteLength > MAX_LOGIN_BODY) return c.text("too large\n", 413, noStore);
  let password = "";
  let code = "";
  try {
    const j = JSON.parse(new TextDecoder().decode(buf));
    if (typeof j?.password !== "string" || typeof j?.code !== "string") throw new Error("shape");
    password = j.password;
    code = j.code;
  } catch {
    return c.text("bad request\n", 400, noStore);
  }
  const pwOk = password.length <= MAX_PASSWORD_LEN && (await pbkdf2Verify(password, c.env.WEB_PASSWORD_HASH));
  // Malformed codes still go through attempt() (as a never-matching TOTP) so they count as a failure.
  let cred: OtpCredential = { kind: "totp", step: null };
  if (code.length <= MAX_OTP_HEADER) {
    if (/^\d{6}$/.test(code.trim())) cred = { kind: "totp", step: await totpMatch(code.trim(), c.env.TOTP_SECRET) };
    else {
      const phrase = parsePhrase(code);
      if (phrase) cred = { kind: "phrase", phrase };
    }
  }
  const ip = c.req.header("X-Web-Client-IP") ?? "";
  const v = await otpGuard(c).attempt(cred, ip, pwOk);
  if (v.status === "locked") return fail(429, { "Retry-After": String(Math.min(v.retryAfter ?? 3600, 86_400)) });
  if (v.status !== "ok") return fail(401);
  const body: WebLoginResponse = { ok: true };
  return c.json(body, 200, noStore);
});

// ---- backup sync status (bearer only via the default-deny middleware) -------

const MAX_SYNC_REPORT = 64 * 1024;
const MAX_SYNC_HOSTS = 100;
const MAX_UNPUSHED = 200;

const isTs = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 4_102_444_800;
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 1e15;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Validate untrusted JSON as a SyncReport; returns a rebuilt copy (unknown keys dropped) or null. */
function parseSyncReport(raw: unknown): SyncReport | null {
  if (!isObj(raw)) return null;
  const { host, at, lastPushTs, sets, unpushedRepos, client, remote } = raw;
  if (typeof host !== "string" || !NAME_RE.test(host)) return null;
  if (typeof at !== "string" || at.length === 0 || at.length > 64) return null;
  if (lastPushTs !== null && !isTs(lastPushTs)) return null;
  if (!isObj(sets)) return null;
  const outSets: SyncReport["sets"] = {};
  for (const [tag, v] of Object.entries(sets)) {
    if (!(SYNC_TAGS as readonly string[]).includes(tag) || !isObj(v)) return null;
    if (v.lastRunTs !== null && !isTs(v.lastRunTs)) return null;
    if (v.lastRc !== null && !(typeof v.lastRc === "number" && Number.isInteger(v.lastRc) && v.lastRc >= -255 && v.lastRc <= 255)) return null;
    const set: SyncSetStatus = { lastRunTs: v.lastRunTs as number | null, lastRc: v.lastRc as number | null };
    if (v.snapshots !== undefined) {
      if (!isCount(v.snapshots)) return null;
      set.snapshots = v.snapshots;
    }
    if (v.sizeBytes !== undefined) {
      if (!isCount(v.sizeBytes)) return null;
      set.sizeBytes = v.sizeBytes;
    }
    outSets[tag as keyof SyncReport["sets"]] = set;
  }
  const out: SyncReport = { host, at, lastPushTs: lastPushTs as number | null, sets: outSets };
  if (unpushedRepos !== undefined) {
    if (!Array.isArray(unpushedRepos) || unpushedRepos.length > MAX_UNPUSHED) return null;
    if (!unpushedRepos.every((r) => typeof r === "string" && r.length <= 512)) return null;
    out.unpushedRepos = unpushedRepos as string[];
  }
  if (client !== undefined) {
    if (typeof client !== "string" || client.length > 64) return null;
    out.client = client;
  }
  if (remote !== undefined) {
    if (!isObj(remote)) return null;
    const { storedBytes, budgetBytes, measuredTs } = remote;
    const num = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0;
    if (!num(storedBytes) || !num(budgetBytes) || !num(measuredTs)) return null;
    const r: RemoteStatus = { storedBytes, budgetBytes, measuredTs };
    out.remote = r;
  }
  return out;
}

app.post("/sync/status", async (c) => {
  const len = Number(c.req.header("Content-Length") ?? "0");
  if (len > MAX_SYNC_REPORT) return c.text("too large\n", 413, noStore);
  const buf = await c.req.arrayBuffer();
  if (buf.byteLength > MAX_SYNC_REPORT) return c.text("too large\n", 413, noStore);
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder().decode(buf));
  } catch {
    return c.text("body must be JSON\n", 400, noStore);
  }
  const report = parseSyncReport(raw);
  if (!report) return c.text("bad report\n", 400, noStore);
  const receivedAt = new Date().toISOString();
  const stored: StoredSyncReport = { ...report, receivedAt };
  await c.env.BUCKET.put(`sync/${report.host}.json`, JSON.stringify(stored), { httpMetadata: { contentType: "application/json" } });
  const ack: SyncStatusAck = { ok: true, receivedAt };
  return c.json(ack, 200, noStore);
});

app.get("/sync/hosts", async (c) => {
  const listed = await c.env.BUCKET.list({ prefix: "sync/", limit: MAX_SYNC_HOSTS });
  const hosts: StoredSyncReport[] = [];
  for (const o of listed.objects.slice(0, MAX_SYNC_HOSTS)) {
    const obj = await c.env.BUCKET.get(o.key);
    if (!obj) continue;
    try {
      hosts.push(JSON.parse(await obj.text()) as StoredSyncReport);
    } catch {
      /* skip corrupt entry */
    }
  }
  const res: SyncHostsResponse = { hosts };
  return c.json(res, 200, noStore);
});

// ---- browse index (R2 BROWSE) ----------------------------------------------
// PUT/DELETE: full bearer only (WEB_TOKEN scope is GET-only, see middleware). Objects are opaque ciphertext.

const BROWSE_KEY_RE = /^[A-Za-z0-9._\-\/]{1,200}$/;
const BROWSE_DEFAULT_LIMIT = 100;
const BROWSE_MAX_LIMIT = 1000;

/** Decode once from the raw URL path, then validate the decoded value. Prefix (list) may end in "/". */
function browseKeyOk(k: string, isPrefix = false): boolean {
  if (isPrefix && k === "") return true;
  if (!BROWSE_KEY_RE.test(k)) return false;
  if (k.includes("..") || k.includes("//") || k.startsWith("/")) return false;
  if (!isPrefix && k.endsWith("/")) return false;
  return true;
}

function browseKey(c: any): string | null {
  const raw = new URL(c.req.url).pathname;
  if (!raw.startsWith("/browse/")) return null;
  let k: string;
  try {
    k = decodeURIComponent(raw.slice("/browse/".length));
  } catch {
    return null;
  }
  return browseKeyOk(k) ? k : null;
}

app.get("/browse", async (c) => {
  const prefix = c.req.query("prefix") ?? "";
  if (!browseKeyOk(prefix, true)) return c.text("bad prefix\n", 400, noStore);
  const limRaw = c.req.query("limit");
  let limit = BROWSE_DEFAULT_LIMIT;
  if (limRaw !== undefined) {
    if (!/^\d{1,5}$/.test(limRaw) || Number(limRaw) < 1) return c.text("bad limit\n", 400, noStore);
    limit = Math.min(Number(limRaw), BROWSE_MAX_LIMIT);
  }
  const cursor = c.req.query("cursor");
  if (cursor !== undefined && (cursor.length === 0 || cursor.length > 2048)) return c.text("bad cursor\n", 400, noStore);
  const listed = await c.env.BROWSE.list({ prefix: prefix || undefined, limit, cursor });
  const res: BrowseListResponse = {
    objects: listed.objects.map((o) => ({ key: o.key, size: o.size, uploaded: o.uploaded.toISOString() })),
    truncated: listed.truncated,
    ...(listed.truncated ? { cursor: listed.cursor } : {}),
  };
  return c.json(res, 200, { "Cache-Control": "private, no-store" });
});

app.put("/browse/*", async (c) => {
  const key = browseKey(c);
  if (!key) return c.text("bad key\n", 400, noStore);
  const len = Number(c.req.header("Content-Length") ?? "0");
  if (len > BROWSE_MAX_BYTES) return c.text("too large\n", 413, noStore);
  const body = await c.req.arrayBuffer();
  if (body.byteLength > BROWSE_MAX_BYTES) return c.text("too large\n", 413, noStore);
  if (body.byteLength === 0) return c.text("empty body\n", 400, noStore);
  await c.env.BROWSE.put(key, body, { httpMetadata: { contentType: "application/octet-stream" } });
  const res: BrowsePutResponse = { ok: true, key, size: body.byteLength };
  return c.json(res, 201, noStore);
});

app.delete("/browse/*", async (c) => {
  const key = browseKey(c);
  if (!key) return c.text("bad key\n", 400, noStore);
  await c.env.BROWSE.delete(key);
  return c.json({ ok: true }, 200, noStore);
});

app.get("/browse/*", async (c) => {
  const key = browseKey(c);
  if (!key) return c.text("bad key\n", 400, noStore);
  const headers: Record<string, string> = {
    "Content-Type": "application/octet-stream",
    "Cache-Control": "private, no-store",
    "Accept-Ranges": "bytes",
  };
  const rangeH = c.req.header("Range");
  const m = rangeH ? /^bytes=(\d*)-(\d*)$/.exec(rangeH.trim()) : null;
  if (m && (m[1] !== "" || m[2] !== "")) {
    const head = await c.env.BROWSE.head(key);
    if (!head) return c.text("not found\n", 404, noStore);
    const size = head.size;
    let start: number;
    let end: number;
    if (m[1] === "") {
      const n = Number(m[2]);
      if (n === 0) return new Response(null, { status: 416, headers: { ...headers, "Content-Range": `bytes */${size}` } });
      start = Math.max(0, size - n);
      end = size - 1;
    } else {
      start = Number(m[1]);
      end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
    }
    if (start >= size || end < start) return new Response(null, { status: 416, headers: { ...headers, "Content-Range": `bytes */${size}` } });
    const obj = await c.env.BROWSE.get(key, { range: { offset: start, length: end - start + 1 } });
    if (!obj) return c.text("not found\n", 404, noStore);
    return new Response((obj as R2ObjectBody).body, {
      status: 206,
      headers: { ...headers, "Content-Range": `bytes ${start}-${end}/${size}`, "Content-Length": String(end - start + 1) },
    });
  }
  const obj = await c.env.BROWSE.get(key);
  if (!obj) return c.text("not found\n", 404, noStore);
  return new Response(obj.body, { headers: { ...headers, "Content-Length": String(obj.size) } });
});

app.notFound((c) => c.text("not found\n", 404, noStore));

export default app;

import { Hono } from "hono";

type Env = {
  Bindings: {
    BUCKET: R2Bucket;
    BOOT_TOKEN: string; // wrangler secret; bearer for every write and for /state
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

// ---- auth + limits middleware ---------------------------------------------

// Default-deny: only these exact GET/HEAD paths are public. Everything else
// (every write, /state/*, unknown paths, any other method) needs the bearer.
// Hono serves HEAD through the GET handlers, so HEAD must follow the same rule.
const PUBLIC_PATHS = new Set(["/", "/bootstrap.sh", "/secrets.age"]);

app.use("*", async (c, next) => {
  const isRead = c.req.method === "GET" || c.req.method === "HEAD";
  const isPublic = isRead && PUBLIC_PATHS.has(c.req.path);

  if (isPublic) {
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

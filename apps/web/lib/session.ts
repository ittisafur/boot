// HMAC-SHA256 signed session cookie. Web Crypto only, so it runs in edge middleware too.
import { envVar } from "./env";

export const SESSION_COOKIE = "boot_session";
export const SESSION_TTL_S = 12 * 3600;

const enc = new TextEncoder();
const prod = () => process.env.NODE_ENV === "production";

/** Fails closed: undefined in production when SESSION_SECRET is unset. A fixed dev key is used only outside production. */
function secret(): string | undefined {
  const s = envVar("SESSION_SECRET");
  if (s && s.length >= 16) return s;
  return prod() ? undefined : "dev-only-session-secret-not-for-production";
}

const b64u = (b: ArrayBuffer | Uint8Array) => {
  const a = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (const x of a) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64u = (s: string) => {
  const t = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(t, (c) => c.charCodeAt(0));
};
const key = (s: string, usage: "sign" | "verify") =>
  crypto.subtle.importKey("raw", enc.encode(s), { name: "HMAC", hash: "SHA-256" }, false, [usage]);

export async function createSession(): Promise<string | null> {
  const s = secret();
  if (!s) return null;
  const body = b64u(enc.encode(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + SESSION_TTL_S })));
  const sig = await crypto.subtle.sign("HMAC", await key(s, "sign"), enc.encode(body));
  return `${body}.${b64u(sig)}`;
}

export async function verifySession(token: string | undefined): Promise<boolean> {
  const s = secret();
  if (!s || !token || token.length > 512) return false;
  const [body, sig, extra] = token.split(".");
  if (!body || !sig || extra !== undefined) return false;
  try {
    const ok = await crypto.subtle.verify("HMAC", await key(s, "verify"), unb64u(sig), enc.encode(body));
    if (!ok) return false;
    const { exp } = JSON.parse(new TextDecoder().decode(unb64u(body)));
    return typeof exp === "number" && exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

export const cookieOptions = () => ({
  httpOnly: true,
  secure: prod(),
  sameSite: "strict" as const,
  path: "/",
  maxAge: SESSION_TTL_S,
});

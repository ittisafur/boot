import "server-only";
import { Encrypter, generateX25519Identity, identityToRecipient } from "age-encryption";
import type { BrowseListResponse, BrowseTabsDoc } from "@boot/api-types";
import { envVar } from "./env";
import { lastDays } from "./browse-crypto";

const DEFAULT_URL = "https://boot.ittisafur.com";

/**
 * DEMO ONLY (mock mode, WEB_TOKEN unset). A throwaway age identity generated on first use and kept for the life of the
 * server process, so the Unlock page can show it and the mock snapshots can be decrypted end to end without a worker.
 * It is never written anywhere, changes on every restart and protects nothing. X25519 because the Unlock form accepts
 * only `AGE-SECRET-KEY-1...` identities. The promise is cached on globalThis, not in a module variable: `next dev`
 * loads a separate copy of this module for the page and for the API route, which would otherwise get different keys.
 */
const demo = globalThis as typeof globalThis & { __bootDemoIdentity?: Promise<string> };
export const demoIdentity = (): Promise<string> => (demo.__bootDemoIdentity ??= generateX25519Identity());

const cfg = () => ({ base: (envVar("BOOT_API_URL") ?? DEFAULT_URL).replace(/\/+$/, ""), token: envVar("WEB_TOKEN") });
export const isMockBrowse = () => !cfg().token;

export async function listBrowse(prefix: string, limit: string | null, cursor: string | null): Promise<Response> {
  const { base, token } = cfg();
  if (!token) return Response.json(mockList(prefix), { headers: noStore() });
  const q = new URLSearchParams({ prefix });
  if (limit) q.set("limit", limit);
  if (cursor) q.set("cursor", cursor);
  try {
    const res = await fetch(`${base}/browse?${q}`, {
      cache: "no-store",
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return upstreamError(res.status);
    return Response.json(await res.json(), { headers: noStore() });
  } catch {
    return upstreamError(0);
  }
}

export async function getBrowseBlob(key: string, range: string | null): Promise<Response> {
  const { base, token } = cfg();
  if (!token) {
    const doc = mockDoc(key);
    if (!doc) return new Response("not found", { status: 404, headers: noStore() });
    const enc = new Encrypter();
    enc.addRecipient(await identityToRecipient(await demoIdentity()));
    const body = await enc.encrypt(JSON.stringify(doc));
    return new Response(body as BodyInit, { headers: { ...noStore(), "Content-Type": "application/octet-stream" } });
  }
  const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
  if (range && /^bytes=\d*-\d*(,\s*\d*-\d*)*$/.test(range)) headers.Range = range;
  try {
    const res = await fetch(`${base}/browse/${key.split("/").map(encodeURIComponent).join("/")}`, {
      cache: "no-store",
      headers,
      signal: AbortSignal.timeout(15000),
    });
    if (res.status === 404) return new Response("not found", { status: 404, headers: noStore() });
    if (res.status !== 200 && res.status !== 206) return upstreamError(res.status);
    const out = new Headers(noStore());
    out.set("Content-Type", "application/octet-stream");
    for (const h of ["Content-Length", "Content-Range", "Accept-Ranges"]) {
      const v = res.headers.get(h);
      if (v) out.set(h, v);
    }
    return new Response(res.body, { status: res.status, headers: out });
  } catch {
    return upstreamError(0);
  }
}

function noStore(): Record<string, string> {
  return { "Cache-Control": "private, no-store" };
}
function upstreamError(status: number): Response {
  return new Response(status === 0 ? "upstream unreachable" : `upstream answered ${status}`, { status: 502, headers: noStore() });
}

// ---- mock data --------------------------------------------------------------------------------------------------

const MOCK_HOST = "mock-laptop";
const MOCK_HOURS = [8, 9, 14, 21];
// today, yesterday and 4 days ago: a gap day so the UI's range logic is exercised (demo data only)
const MOCK_DAYS = () => {
  const d = lastDays(5);
  return [d[0], d[1], d[4]];
};

function mockList(prefix: string): BrowseListResponse {
  const objects = MOCK_DAYS().flatMap((day) =>
    MOCK_HOURS.map((h) => ({ key: `tabs/${MOCK_HOST}/${day}/${String(h).padStart(2, "0")}.json.age`, size: 600, uploaded: `${day}T${String(h).padStart(2, "0")}:00:00.000Z` })),
  );
  return { objects: objects.filter((o) => o.key.startsWith(prefix)), truncated: false };
}

function mockDoc(key: string): BrowseTabsDoc | null {
  const m = /^tabs\/([^/]+)\/(\d{4}-\d{2}-\d{2})\/(\d{2})\.json\.age$/.exec(key);
  if (!m) return null;
  const hour = Number(m[3]);
  const ts = Math.floor(Date.parse(`${m[2]}T${m[3]}:00:00Z`) / 1000);
  const t = (browser: string, profile: string, window: number, index: number, title: string, url: string, pinned = false) =>
    ({ browser, profile, window, index, title, url, pinned, lastActiveTs: ts });
  const tabs = [
    t("chrome", "Default", 0, 0, "Demo: boot sync", "https://app.boot.ittisafur.com/", true),
    t("chrome", "Default", 0, 1, "Cloudflare Workers docs", "https://developers.cloudflare.com/workers/"),
    t("chrome", "Default", 1, 0, `Demo snapshot for hour ${m[3]}`, `https://example.com/hour/${hour}`),
    t("firefox", "abc123.default-release", 0, 0, "Mozilla Developer Network", "https://developer.mozilla.org/"),
    t("firefox", "abc123.default-release", 0, 1, "age encryption", "https://age-encryption.org/", true),
  ];
  const profiles = [
    { browser: "chrome", profile: "Default", name: "Demo Person", user: "demo@example.test" },
    { browser: "firefox", profile: "abc123.default-release", name: "default-release" },
  ];
  // the oldest mock day has no names, like snapshots taken before names were recorded
  return { version: 1, host: m[1], capturedTs: ts, tabs, ...(m[2] === MOCK_DAYS()[2] ? {} : { profiles }) };
}

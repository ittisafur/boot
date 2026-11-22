import "server-only";
import type { StoredSyncReport, SyncHostsResponse, SyncTag } from "@boot/api-types";
import { SYNC_TAGS } from "@boot/api-types";
import { envVar } from "./env";

export { SYNC_TAGS };

const DEFAULT_URL = "https://boot.levantarlabs.com";

/** What /otp-status returns today (contract types it as Record<string, unknown>). Never contains secrets. */
export type OtpStatusView = {
  seedSet: boolean;
  seedValid: boolean;
  serverTimeIso: string | null;
  globalFailsLastHour: number;
  globalFailsLast24h: number;
  globalLockedUntilIso: string | null;
  lockedClientCount: number;
  backupCodesTotal: number;
  backupCodesRemaining: number;
};

export type Result<T> = { ok: true; data: T; mock: boolean } | { ok: false; error: string };

function config() {
  return { base: (envVar("BOOT_API_URL") ?? DEFAULT_URL).replace(/\/+$/, ""), token: envVar("WEB_TOKEN") };
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const { base, token } = config();
  const res = await fetch(base + path, {
    ...init,
    cache: "no-store",
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`boot API ${path} answered ${res.status}`);
  return (await res.json()) as T;
}

const num = (v: unknown, d = 0) => (typeof v === "number" && Number.isFinite(v) ? v : d);
const str = (v: unknown) => (typeof v === "string" ? v : null);

export async function getHosts(): Promise<Result<StoredSyncReport[]>> {
  if (!config().token) return { ok: true, mock: true, data: mockHosts() };
  try {
    const r = await call<SyncHostsResponse>("/sync/hosts");
    return { ok: true, mock: false, data: r.hosts };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

export async function getOtpStatus(): Promise<Result<OtpStatusView>> {
  if (!config().token) return { ok: true, mock: true, data: mockOtp() };
  try {
    const r = await call<Record<string, unknown>>("/otp-status");
    // Pick only known non-secret fields; anything else the worker adds is dropped.
    return {
      ok: true,
      mock: false,
      data: {
        seedSet: r.seedSet === true,
        seedValid: r.seedValid === true,
        serverTimeIso: str(r.serverTimeIso),
        globalFailsLastHour: num(r.globalFailsLastHour),
        globalFailsLast24h: num(r.globalFailsLast24h),
        globalLockedUntilIso: str(r.globalLockedUntilIso),
        lockedClientCount: num(r.lockedClientCount),
        backupCodesTotal: num(r.backupCodesTotal),
        backupCodesRemaining: num(r.backupCodesRemaining),
      },
    };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

/** Local until @boot/api-types exports WebLoginRequest / WebLoginResponse. */
type WebLoginRequest = { password: string; code: string };

/** Mock login exists only outside production and only when no token is configured. */
export function isMockLogin(): boolean {
  return process.env.NODE_ENV !== "production" && !config().token;
}

/** "ok" | "denied" (401/403/429, deliberately not distinguished) | "unavailable". Never logs credentials. */
export async function webLogin(password: string, code: string, ip: string): Promise<"ok" | "denied" | "unavailable"> {
  if (isMockLogin()) return code === "000000" ? "ok" : "denied";
  const { base, token } = config();
  if (!token) return "unavailable";
  const body: WebLoginRequest = { password, code };
  try {
    const res = await fetch(base + "/web-login", {
      method: "POST",
      cache: "no-store",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-Web-Client-IP": ip },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
    });
    if (res.status === 200) return "ok";
    if (res.status === 401 || res.status === 403 || res.status === 429) return "denied";
    return "unavailable";
  } catch {
    return "unavailable";
  }
}

export async function unlockOtp(): Promise<{ ok: boolean; message: string }> {
  if (!config().token) return { ok: true, message: "Mock mode: nothing was unlocked." };
  try {
    const r = await call<{ ok: boolean; cleared?: unknown }>("/otp-unlock", { method: "POST" });
    return { ok: r.ok === true, message: r.ok ? "Locks cleared." : "The worker refused the unlock." };
  } catch (e) {
    return { ok: false, message: (e as Error).message };
  }
}

// ---- mock data (dev only; shown with a visible banner) ----------------------

function mockHosts(): StoredSyncReport[] {
  const now = Math.floor(Date.now() / 1000);
  const m = (mins: number) => now - mins * 60;
  const set = (ts: number | null, rc = 0, size?: number) => ({ lastRunTs: ts, lastRc: ts === null ? null : rc, sizeBytes: size });
  return [
    {
      host: "mock-laptop",
      at: new Date().toISOString(),
      receivedAt: new Date().toISOString(),
      lastPushTs: m(25),
      client: "mock",
      sets: {
        learnings: set(m(30), 0, 4_200_000),
        tabs: set(m(20), 0, 310_000),
        browsers: set(m(200), 0, 88_000_000),
        works: set(m(600), 0, 3_100_000_000),
        media: set(m(60 * 50), 0, 41_000_000_000),
      },
      unpushedRepos: ["~/dotfiles"],
      remote: { storedBytes: 5_100_000_000, budgetBytes: 6 * 1024 ** 3, measuredTs: m(180) },
    },
    {
      host: "mock-desktop",
      at: new Date().toISOString(),
      receivedAt: new Date().toISOString(),
      lastPushTs: m(60 * 9),
      client: "mock",
      sets: {
        learnings: set(m(500), 0),
        tabs: set(m(500), 1),
        browsers: set(m(500), 0),
        works: set(m(700), 0),
        media: set(null),
      },
    },
  ];
}

function mockOtp(): OtpStatusView {
  return {
    seedSet: true,
    seedValid: true,
    serverTimeIso: new Date().toISOString(),
    globalFailsLastHour: 2,
    globalFailsLast24h: 3,
    globalLockedUntilIso: null,
    lockedClientCount: 1,
    backupCodesTotal: 10,
    backupCodesRemaining: 8,
  };
}

export type { SyncTag };

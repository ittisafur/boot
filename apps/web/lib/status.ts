import type { SyncSetStatus, SyncTag } from "@boot/api-types";

export type SetState = "ok" | "stale" | "failed" | "never";

const H = 3600;
/** Max age before a set counts as stale. Mirrors the limits in `bak status` (STALE_* in bin/.local/bin/bak). */
export const STALE_AFTER_S: Record<SyncTag, number> = {
  learnings: 3 * H,
  tabs: 3 * H,
  history: 36 * H, // daily: History + Bookmarks files of every profile
  browsers: 14 * 24 * H, // copied only while no browser is open
  works: 36 * H,
  media: 7 * 24 * H,
  databases: 36 * H, // daily dumps of the running Postgres/MySQL containers
  downloads: 9 * 24 * H, // weekly
  home: 9 * 24 * H, // weekly: loose files in ~
};

export function setState(tag: SyncTag, s: SyncSetStatus | undefined, nowS: number): SetState {
  if (!s || s.lastRunTs === null) return "never";
  // rc 0 = ok, 10 = skipped (nothing to do); anything else is a failure
  if (s.lastRc !== null && s.lastRc !== 0 && s.lastRc !== 10) return "failed";
  return nowS - s.lastRunTs > STALE_AFTER_S[tag] ? "stale" : "ok";
}

export function age(ts: number | null, nowS: number): string {
  if (ts === null) return "never";
  const d = Math.max(0, nowS - ts);
  if (d < 90) return "just now";
  if (d < 90 * 60) return `${Math.round(d / 60)} min ago`;
  if (d < 48 * H) return `${Math.round(d / H)} h ago`;
  return `${Math.round(d / 86400)} d ago`;
}

export function bytes(n?: number): string {
  if (n === undefined) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) (n /= 1000), i++;
  return `${n.toFixed(n < 10 && i ? 1 : 0)} ${u[i]}`;
}

const GIB = 1024 ** 3;

/** Bytes as GiB, e.g. "2.5 GiB" (binary units, matches how the R2 budget is configured). */
export function gib(n: number): string {
  const v = n / GIB;
  return `${v.toFixed(v < 10 ? 1 : 0).replace(/\.0$/, "")} GiB`;
}

/** Usage percent, 0 when there is no budget. Not clamped (over budget is > 100). */
export function percent(used: number, budget: number): number {
  return budget > 0 ? (used / budget) * 100 : 0;
}

export type UsageLevel = "ok" | "warn" | "bad";
export function usageLevel(pct: number): UsageLevel {
  return pct > 100 ? "bad" : pct > 75 ? "warn" : "ok";
}

import type { SyncSetStatus, SyncTag } from "@boot/api-types";

export type SetState = "ok" | "stale" | "failed" | "never";

const H = 3600;
/** Max age before a set counts as stale. */
export const STALE_AFTER_S: Record<SyncTag, number> = {
  learnings: 2 * H,
  tabs: 2 * H,
  browsers: 2 * H,
  works: 36 * H,
  media: 36 * H,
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

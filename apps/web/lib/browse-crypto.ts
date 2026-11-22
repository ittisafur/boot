// Framework-free browse helpers: key/identity validation, age decrypt, tab grouping/search. No browser or server-only
// imports so node (--experimental-strip-types) and Next can both load it.
import { Decrypter } from "age-encryption";
import type { BrowseTab, BrowseTabsDoc } from "@boot/api-types";

const KEY_RE = /^[A-Za-z0-9._\-\/]{1,200}$/;
const IDENTITY_RE = /^AGE-SECRET-KEY-1[A-Z0-9]{50,120}$/;

/** Same rule as the worker: charset, <=200 chars, no "..", no "//", no leading "/". */
export function isValidKey(key: unknown): key is string {
  return typeof key === "string" && KEY_RE.test(key) && !key.includes("..") && !key.includes("//") && !key.startsWith("/");
}

/** A list prefix must be a valid key shape and live under tabs/. */
export function isValidTabsPrefix(prefix: unknown): prefix is string {
  return isValidKey(prefix) && prefix.startsWith("tabs/");
}

/** Trim and shape-check a pasted identity. Returns the normalised identity or null. Shape only, not a key-validity proof. */
export function normalizeIdentity(input: string): string | null {
  const s = input.trim().toUpperCase();
  return IDENTITY_RE.test(s) ? s : null;
}

export async function decryptBytesToText(identity: string, ciphertext: Uint8Array): Promise<string> {
  const d = new Decrypter();
  d.addIdentity(identity);
  return d.decrypt(ciphertext, "text");
}

export function parseTabsDoc(text: string): BrowseTabsDoc {
  const v = JSON.parse(text) as Partial<BrowseTabsDoc>;
  if (!v || v.version !== 1 || !Array.isArray(v.tabs)) throw new Error("not a tabs document");
  return v as BrowseTabsDoc;
}

export async function decryptTabsDoc(identity: string, ciphertext: Uint8Array): Promise<BrowseTabsDoc> {
  return parseTabsDoc(await decryptBytesToText(identity, ciphertext));
}

// ---- key layout: tabs/<host>/<YYYY-MM-DD>/<HH>.json.age ---------------------------------------------------------

export type ParsedTabsKey = { key: string; host: string; day: string; hour: number };
const TABS_KEY_RE = /^tabs\/([A-Za-z0-9._-]+)\/(\d{4}-\d{2}-\d{2})\/(\d{2})\.json\.age$/;

export function parseTabsKey(key: string): ParsedTabsKey | null {
  const m = TABS_KEY_RE.exec(key);
  if (!m) return null;
  const hour = Number(m[3]);
  return hour >= 0 && hour <= 23 ? { key, host: m[1], day: m[2], hour } : null;
}

export function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/** YYYY-MM-DD in the viewer's local time zone. */
export function localDay(d: Date): string {
  const p = (x: number) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/** The last `n` days (UTC, or the viewer's local days with `local`), newest first. */
export function lastDays(n: number, now: Date = new Date(), local = false): string[] {
  return Array.from({ length: n }, (_, i) => {
    const d = new Date(now.getTime() - i * 86_400_000);
    return local ? localDay(d) : utcDay(d);
  });
}

export type TabsIndex = { hosts: string[]; byHost: Record<string, Record<string, Record<number, string>>> };

/**
 * Index list keys as host -> day -> hour -> key, ignoring anything that is not a tabs key. Keys are UTC; with `local`
 * the day/hour are converted to the viewer's time zone (the value is still the original key).
 */
export function indexKeys(keys: string[], local = false): TabsIndex {
  const byHost: TabsIndex["byHost"] = {};
  for (const k of keys) {
    const p = parseTabsKey(k);
    if (!p) continue;
    let day = p.day, hour = p.hour;
    if (local) {
      const d = new Date(`${p.day}T${String(p.hour).padStart(2, "0")}:00:00Z`);
      day = localDay(d);
      hour = d.getHours();
    }
    ((byHost[p.host] ??= {})[day] ??= {})[hour] = p.key;
  }
  return { hosts: Object.keys(byHost).sort(), byHost };
}

// ---- grouping / search ------------------------------------------------------------------------------------------

export function urlHost(url: string): string {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

/** Only http(s) links are rendered as anchors; anything else (javascript:, data:) is shown as text. */
export function isSafeHref(url: string): boolean {
  try {
    const p = new URL(url).protocol;
    return p === "http:" || p === "https:";
  } catch {
    return false;
  }
}

export function filterTabs(tabs: BrowseTab[], query: string): BrowseTab[] {
  const q = query.trim().toLowerCase();
  if (!q) return tabs;
  const words = q.split(/\s+/);
  return tabs.filter((t) => {
    const hay = `${t.title}\n${t.url}`.toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

export type TabWindow = { window: number; tabs: BrowseTab[] };
export type TabProfile = { profile: string; windows: TabWindow[] };
export type TabBrowser = { browser: string; profiles: TabProfile[] };

/** browser > profile > window, each level sorted; tabs by index. */
export function groupTabs(tabs: BrowseTab[]): TabBrowser[] {
  const tree = new Map<string, Map<string, Map<number, BrowseTab[]>>>();
  for (const t of tabs) {
    const p = tree.get(t.browser) ?? new Map();
    const w = p.get(t.profile) ?? new Map();
    const l = w.get(t.window) ?? [];
    l.push(t);
    w.set(t.window, l);
    p.set(t.profile, w);
    tree.set(t.browser, p);
  }
  const byStr = (a: string, b: string) => a.localeCompare(b);
  return [...tree.keys()].sort(byStr).map((browser) => ({
    browser,
    profiles: [...tree.get(browser)!.keys()].sort(byStr).map((profile) => ({
      profile,
      windows: [...tree.get(browser)!.get(profile)!.entries()]
        .sort((a, b) => a[0] - b[0])
        .map(([window, ts]) => ({ window, tabs: [...ts].sort((a, b) => a.index - b.index) })),
    })),
  }));
}

/** Newline-joined http(s) URLs for the clipboard. */
export function urlsText(tabs: BrowseTab[]): string {
  return tabs.map((t) => t.url).filter(isSafeHref).join("\n");
}

// ---- date range over what the bucket actually holds -------------------------------------------------------------

export type SnapshotRef = { day: string; hour: number; key: string };

/** Earliest and latest day (local) that has at least one snapshot for the host, or null when it has none. */
export function availableRange(index: TabsIndex, host: string): { min: string; max: string; snapshots: number } | null {
  const days = Object.keys(index.byHost[host] ?? {}).sort();
  if (days.length === 0) return null;
  let snapshots = 0;
  for (const d of days) snapshots += Object.keys(index.byHost[host][d]).length;
  return { min: days[0], max: days[days.length - 1], snapshots };
}

/** Clamp a [from, to] day range into [min, max] and order it. Day strings compare lexicographically. */
export function clampRange(from: string, to: string, min: string, max: string): { from: string; to: string } {
  const c = (d: string) => (d < min ? min : d > max ? max : d);
  const a = c(from || min), b = c(to || max);
  return a <= b ? { from: a, to: b } : { from: b, to: a };
}

/** Every snapshot of the host with from <= day <= to, oldest first. */
export function snapshotsInRange(index: TabsIndex, host: string, from: string, to: string): SnapshotRef[] {
  const out: SnapshotRef[] = [];
  const days = index.byHost[host] ?? {};
  for (const day of Object.keys(days).sort()) {
    if (day < from || day > to) continue;
    for (const h of Object.keys(days[day]).map(Number).sort((a, b) => a - b)) out.push({ day, hour: h, key: days[day][h] });
  }
  return out;
}

export type MergedTab = {
  browser: string;
  profile: string;
  title: string;
  url: string;
  pinned: boolean;
  /** sortable "YYYY-MM-DDTHH" (local) of the first / last snapshot the tab appeared in */
  firstSeen: string;
  lastSeen: string;
  snapshots: number;
};

/** Tabs seen across snapshots, de-duplicated by browser+profile+url. `docs` must be oldest first. Newest title wins. */
export function mergeTabs(docs: { day: string; hour: number; tabs: BrowseTab[] }[]): MergedTab[] {
  const map = new Map<string, MergedTab>();
  for (const d of docs) {
    const at = `${d.day}T${String(d.hour).padStart(2, "0")}`;
    for (const t of d.tabs) {
      const k = `${t.browser}\u0000${t.profile}\u0000${t.url}`;
      const m = map.get(k);
      if (m) {
        m.lastSeen = at;
        m.snapshots++;
        if (t.title) m.title = t.title;
        m.pinned = t.pinned;
      } else {
        map.set(k, { browser: t.browser, profile: t.profile, title: t.title, url: t.url, pinned: t.pinned, firstSeen: at, lastSeen: at, snapshots: 1 });
      }
    }
  }
  return [...map.values()].sort((a, b) => (a.lastSeen === b.lastSeen ? a.title.localeCompare(b.title) : a.lastSeen < b.lastSeen ? 1 : -1));
}

/** Compact display form of a URL: host + path, no query/fragment (those can be long and carry tokens). Full URL stays in the href. */
export function shortUrl(url: string, max = 90): string {
  try {
    const u = new URL(url);
    const s = `${u.host}${u.pathname === "/" ? "" : u.pathname}${u.search || u.hash ? "?…" : ""}`;
    return s.length > max ? `${s.slice(0, max - 1)}…` : s;
  } catch {
    return url.length > max ? `${url.slice(0, max - 1)}…` : url;
  }
}

/** At most `max` items spread evenly across `items`, always keeping the first and the last. Order is preserved. */
export function sampleEvenly<T>(items: T[], max: number): T[] {
  if (max < 2 || items.length <= max) return items.length <= max ? items : [items[items.length - 1]];
  const out: T[] = [];
  for (let i = 0; i < max; i++) out.push(items[Math.round((i * (items.length - 1)) / (max - 1))]);
  return out;
}

// ---- profile names ----------------------------------------------------------------------------------------------

export type ProfileNames = Map<string, { name: string; user?: string }>;
const pk = (browser: string, profile: string) => `${browser}\u0000${profile}`;

/** browser+profile directory -> the name the browser shows. Later docs override earlier ones; older docs may have none. */
export function profileNames(docs: { profiles?: { browser: string; profile: string; name: string; user?: string }[] }[]): ProfileNames {
  const m: ProfileNames = new Map();
  for (const d of docs) for (const p of d.profiles ?? []) if (p.name) m.set(pk(p.browser, p.profile), { name: p.name, user: p.user });
  return m;
}

/** Display label for a profile directory; falls back to the directory name when the browser's name is unknown. */
export function profileLabel(names: ProfileNames, browser: string, profile: string): string {
  return names.get(pk(browser, profile))?.name ?? profile;
}

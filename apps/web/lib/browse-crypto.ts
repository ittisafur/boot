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

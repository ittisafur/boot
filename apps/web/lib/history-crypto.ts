import type { BrowseHistoryDoc } from "@boot/api-types";
import { decryptBytesToText, isValidKey } from "./browse-crypto";

const HISTORY_KEY_RE = /^history\/([A-Za-z0-9._-]+)\/(\d{4}-\d{2}-\d{2})\.json\.age$/;

export function parseHistoryKey(key: string): { key: string; host: string; day: string } | null {
  const m = HISTORY_KEY_RE.exec(key);
  return m ? { key, host: m[1], day: m[2] } : null;
}

export function isValidHistoryPrefix(prefix: unknown): prefix is string {
  return isValidKey(prefix) && typeof prefix === "string" && prefix.startsWith("history/");
}

export type HistoryIndex = { hosts: string[]; byHost: Record<string, Record<string, string>> };

export function indexHistoryKeys(keys: string[]): HistoryIndex {
  const byHost: HistoryIndex["byHost"] = {};
  for (const k of keys) {
    const p = parseHistoryKey(k);
    if (!p) continue;
    (byHost[p.host] ??= {})[p.day] = p.key;
  }
  return { hosts: Object.keys(byHost).sort(), byHost };
}

export function parseHistoryDoc(text: string): BrowseHistoryDoc {
  const v = JSON.parse(text) as Partial<BrowseHistoryDoc>;
  if (!v || v.version !== 1 || !Array.isArray(v.visits)) throw new Error("not a history document");
  return v as BrowseHistoryDoc;
}

export async function decryptHistoryDoc(identity: string, ciphertext: Uint8Array): Promise<BrowseHistoryDoc> {
  return parseHistoryDoc(await decryptBytesToText(identity, ciphertext));
}

export function filterVisits(doc: BrowseHistoryDoc, query: string): BrowseHistoryDoc["visits"] {
  const q = query.trim().toLowerCase();
  if (!q) return doc.visits;
  return doc.visits.filter((v) => v.url.toLowerCase().includes(q) || v.title.toLowerCase().includes(q));
}
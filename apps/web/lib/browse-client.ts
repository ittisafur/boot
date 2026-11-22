// Browser-only. The age identity lives in IndexedDB (or memory if unavailable) and is never sent anywhere.
import type { BrowseListResponse, BrowseTabsDoc } from "@boot/api-types";
import { decryptTabsDoc, isValidKey, normalizeIdentity } from "./browse-crypto";

const DB = "boot-browse";
const STORE = "kv";
const KEY = "age-identity";
let memory: string | null = null;

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idb<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb();
  try {
    return await new Promise<T>((resolve, reject) => {
      const r = fn(db.transaction(STORE, mode).objectStore(STORE));
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  } finally {
    db.close();
  }
}

export async function loadIdentity(): Promise<string | null> {
  if (memory) return memory;
  try {
    const v = await idb<unknown>("readonly", (s) => s.get(KEY));
    if (typeof v === "string" && normalizeIdentity(v)) return (memory = v);
  } catch {
    /* IndexedDB unavailable: memory only */
  }
  return null;
}

/** Validates the format, keeps it in memory, and persists best-effort. Returns false when the format is wrong. */
export async function saveIdentity(input: string): Promise<{ ok: boolean; persisted: boolean }> {
  const id = normalizeIdentity(input);
  if (!id) return { ok: false, persisted: false };
  memory = id;
  try {
    await idb("readwrite", (s) => s.put(id, KEY));
    return { ok: true, persisted: true };
  } catch {
    return { ok: true, persisted: false };
  }
}

export async function clearIdentity(): Promise<void> {
  memory = null;
  try {
    await idb("readwrite", (s) => s.delete(KEY));
  } catch {
    /* nothing stored or unavailable */
  }
}

const keyPath = (key: string) => key.split("/").map(encodeURIComponent).join("/");

export async function listKeys(prefix: string): Promise<BrowseListResponse["objects"]> {
  const out: BrowseListResponse["objects"] = [];
  let cursor: string | undefined;
  for (let i = 0; i < 60; i++) { // 60k keys: a year of hourly snapshots for several hosts
    const q = new URLSearchParams({ prefix, limit: "1000" });
    if (cursor) q.set("cursor", cursor);
    const res = await fetch(`/api/browse?${q}`, { cache: "no-store", credentials: "same-origin" });
    if (!res.ok) throw new Error(res.status === 401 ? "Session expired, sign in again." : `Listing failed (${res.status}).`);
    const page = (await res.json()) as BrowseListResponse;
    out.push(...page.objects);
    if (!page.truncated || !page.cursor) break;
    cursor = page.cursor;
  }
  return out;
}

export class NotUnlockedError extends Error {}

/** Fetch /api/browse/<key> (ciphertext) and decrypt it locally. Error messages never include plaintext or the identity. */
export async function decryptToJson(key: string): Promise<BrowseTabsDoc> {
  if (!isValidKey(key)) throw new Error("Invalid key.");
  const identity = await loadIdentity();
  if (!identity) throw new NotUnlockedError("Not unlocked.");
  const res = await fetch(`/api/browse/${keyPath(key)}`, { cache: "no-store", credentials: "same-origin" });
  if (res.status === 404) throw new Error("That snapshot does not exist.");
  if (!res.ok) throw new Error(`Download failed (${res.status}).`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  try {
    return await decryptTabsDoc(identity, bytes);
  } catch {
    throw new Error("Could not decrypt this snapshot. Is the pasted identity the right one?");
  }
}

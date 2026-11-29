"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import type { BrowseHistoryDoc } from "@boot/api-types";
import { listKeys, loadIdentity, NotUnlockedError } from "@/lib/browse-client";
import { isValidKey } from "@/lib/browse-crypto";
import { decryptHistoryDoc, filterVisits, indexHistoryKeys } from "@/lib/history-crypto";
import "../tabs/tabs.css";

type Phase = "loading" | "locked" | "ready" | "error";

const DAY_FMT = new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric", month: "short", year: "numeric" });

export function HistoryClient() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [error, setError] = useState("");
  const [host, setHost] = useState("");
  const [day, setDay] = useState("");
  const [doc, setDoc] = useState<BrowseHistoryDoc | null>(null);
  const [query, setQuery] = useState("");
  const [days, setDays] = useState<string[]>([]);

  useEffect(() => {
    (async () => {
      if (!(await loadIdentity())) return setPhase("locked");
      try {
        const idx = indexHistoryKeys((await listKeys("history/")).map((o) => o.key));
        const h = idx.hosts[0] ?? "";
        setHost(h);
        const d = Object.keys(idx.byHost[h] ?? {}).sort();
        setDays(d);
        setDay(d[d.length - 1] ?? "");
        setPhase("ready");
      } catch (e) {
        setError((e as Error).message);
        setPhase("error");
      }
    })();
  }, []);

  useEffect(() => {
    if (phase !== "ready" || !host || !day) return;
    let live = true;
    (async () => {
      setError("");
      setDoc(null);
      const key = `history/${host}/${day}.json.age`;
      if (!isValidKey(key)) throw new Error("Invalid key.");
      try {
        const id = await loadIdentity();
        if (!id) throw new NotUnlockedError("Not unlocked.");
        const keyPath = key.split("/").map(encodeURIComponent).join("/");
        const res = await fetch(`/api/browse/${keyPath}`, { cache: "no-store", credentials: "same-origin" });
        if (res.status === 404) throw new Error("No snapshot for this day.");
        if (!res.ok) throw new Error(`Download failed (${res.status}).`);
        const parsed = await decryptHistoryDoc(id, new Uint8Array(await res.arrayBuffer()));
        if (live) setDoc(parsed);
      } catch (e) {
        if (!live) return;
        if (e instanceof NotUnlockedError) return setPhase("locked");
        setError((e as Error).message);
      }
    })();
    return () => {
      live = false;
    };
  }, [phase, host, day]);

  const visits = useMemo(() => (doc ? filterVisits(doc, query) : []), [doc, query]);
  const bookmarks = useMemo(() => {
    if (!doc) return [];
    const q = query.trim().toLowerCase();
    if (!q) return doc.bookmarks;
    return doc.bookmarks.filter((b) => b.url.toLowerCase().includes(q) || b.title.toLowerCase().includes(q));
  }, [doc, query]);

  if (phase === "locked") {
    return (
      <p>
        <Link href="/unlock">Unlock</Link> with your age identity to decrypt history snapshots.
      </p>
    );
  }
  if (phase === "loading") return <p>Loading…</p>;
  if (phase === "error") return <p className="err">{error}</p>;

  return (
    <div className="tabs-wrap">
      <div className="tabs-toolbar">
        <label>
          Host
          <input value={host} readOnly />
        </label>
        <label>
          Day
          <select value={day} onChange={(e) => setDay(e.target.value)}>
            {days.map((d) => (
              <option key={d} value={d}>
                {DAY_FMT.format(new Date(`${d}T12:00:00Z`))}
              </option>
            ))}
          </select>
        </label>
        <label className="grow">
          Search
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="url or title" />
        </label>
      </div>
      {error && <p className="err">{error}</p>}
      {!doc && !error && <p>Decrypting…</p>}
      {doc && (
        <>
          <h2>Visits ({visits.length})</h2>
          <ul className="tab-list">
            {visits.slice(0, 500).map((v, i) => (
              <li key={`${v.url}-${i}`}>
                <a href={v.url} target="_blank" rel="noreferrer">
                  {v.title || v.url}
                </a>
                <span className="muted">
                  {v.browser}/{v.profile}
                </span>
              </li>
            ))}
          </ul>
          <h2>Bookmarks ({bookmarks.length})</h2>
          <ul className="tab-list">
            {bookmarks.slice(0, 300).map((b, i) => (
              <li key={`${b.url}-${i}`}>
                <a href={b.url} target="_blank" rel="noreferrer">
                  {b.title || b.url}
                </a>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
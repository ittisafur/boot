"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import type { BrowseTabsDoc } from "@boot/api-types";
import { decryptToJson, listKeys, loadIdentity, NotUnlockedError } from "@/lib/browse-client";
import {
  availableRange,
  clampRange,
  filterTabs,
  groupTabs,
  indexKeys,
  isSafeHref,
  mergeTabs,
  profileLabel,
  profileNames,
  sampleEvenly,
  shortUrl,
  snapshotsInRange,
  urlHost,
  urlsText,
  type MergedTab,
  type SnapshotRef,
  type TabsIndex,
} from "@/lib/browse-crypto";
import "./tabs.css";

type Phase = "loading" | "locked" | "ready" | "error";
type Mode = "snapshot" | "seen";
const MAX_SEEN = 240;

const WHEN = new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
/** "YYYY-MM-DD" + hour (local) -> readable local label */
const label = (day: string, hour: number) => WHEN.format(new Date(`${day}T${String(hour).padStart(2, "0")}:00:00`));
const labelAt = (at: string) => label(at.slice(0, 10), Number(at.slice(11, 13)));

export function TabsClient() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [error, setError] = useState("");
  const [index, setIndex] = useState<TabsIndex | null>(null);
  const [host, setHost] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [mode, setMode] = useState<Mode>("snapshot");
  const [pos, setPos] = useState(0);
  const [docs, setDocs] = useState<Record<string, BrowseTabsDoc>>({});
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [query, setQuery] = useState("");
  const [copied, setCopied] = useState("");
  const cache = useRef(new Map<string, BrowseTabsDoc>());

  useEffect(() => {
    (async () => {
      if (!(await loadIdentity())) return setPhase("locked");
      try {
        const idx = indexKeys((await listKeys("tabs/")).map((o) => o.key), true);
        setIndex(idx);
        setHost(idx.hosts[0] ?? "");
        setPhase("ready");
      } catch (e) {
        setError((e as Error).message);
        setPhase("error");
      }
    })();
  }, []);

  // What the bucket actually holds for this host: the picker can't go outside it.
  const avail = useMemo(() => (index && host ? availableRange(index, host) : null), [index, host]);

  // Default range: the latest day with data. Re-clamped whenever the host (and so the available range) changes.
  useEffect(() => {
    if (!avail) return;
    const r = clampRange(from, to, avail.min, avail.max);
    if (!from || !to) return void (setFrom(avail.max), setTo(avail.max));
    if (r.from !== from) setFrom(r.from);
    if (r.to !== to) setTo(r.to);
  }, [avail, from, to]);

  const snaps: SnapshotRef[] = useMemo(
    () => (index && host && from && to ? snapshotsInRange(index, host, from, to) : []),
    [index, host, from, to],
  );

  // Snapshot mode: jump to the newest snapshot of the range whenever the range changes.
  useEffect(() => setPos(Math.max(0, snaps.length - 1)), [snaps]);

  const current = mode === "snapshot" ? snaps[pos] : undefined;
  // Keys to decrypt: one snapshot, or every snapshot in the range for the "all tabs seen" view.
  // A year of hourly snapshots is thousands of files: the merged view reads an even sample of at most MAX_SEEN of them.
  const seenSnaps = useMemo(() => sampleEvenly(snaps, MAX_SEEN), [snaps]);
  const wanted = useMemo(() => (mode === "snapshot" ? (current ? [current] : []) : seenSnaps), [mode, current, seenSnaps]);

  useEffect(() => {
    let live = true;
    setError("");
    const missing = wanted.filter((s) => !cache.current.has(s.key));
    const publish = () => live && setDocs(Object.fromEntries(wanted.filter((s) => cache.current.has(s.key)).map((s) => [s.key, cache.current.get(s.key)!])));
    publish();
    if (missing.length === 0) return void setProgress(null);
    let done = 0;
    setProgress({ done, total: missing.length });
    const queue = [...missing];
    const worker = async () => {
      for (let s = queue.shift(); s && live; s = queue.shift()) {
        try {
          cache.current.set(s.key, await decryptToJson(s.key));
        } catch (e) {
          if (!live) return;
          if (e instanceof NotUnlockedError) return setPhase("locked");
          setError((e as Error).message);
        }
        done++;
        if (live) {
          setProgress({ done, total: missing.length });
          if (mode === "snapshot" || done % 8 === 0) publish();
        }
      }
    };
    Promise.all(Array.from({ length: Math.min(6, missing.length) }, worker)).then(() => {
      publish();
      if (live) setProgress(null);
    });
    return () => {
      live = false;
    };
  }, [wanted, mode]);

  const doc = current ? docs[current.key] : undefined;
  const merged: MergedTab[] = useMemo(
    () => (mode === "seen" ? mergeTabs(wanted.filter((s) => docs[s.key]).map((s) => ({ day: s.day, hour: s.hour, tabs: docs[s.key].tabs }))) : []),
    [mode, wanted, docs],
  );

  // Names from every doc read so far (newest wins), so older snapshots without names still get labelled.
  const names = useMemo(
    () => profileNames(wanted.filter((s) => docs[s.key]).map((s) => docs[s.key])),
    [wanted, docs],
  );
  const pname = (browser: string, profile: string) => profileLabel(names, browser, profile);

  const shown = useMemo(() => filterTabs(doc?.tabs ?? [], query), [doc, query]);
  const groups = useMemo(() => groupTabs(shown), [shown]);
  const mergedShown = useMemo(
    () => merged.filter((t) => filterTabs([{ ...t, window: 0, index: 0, lastActiveTs: null }], query).length > 0),
    [merged, query],
  );

  async function copyAll() {
    const urls = mode === "snapshot" ? urlsText(shown) : mergedShown.map((t) => t.url).join("\n");
    const n = mode === "snapshot" ? shown.length : mergedShown.length;
    try {
      await navigator.clipboard.writeText(urls);
      setCopied(`Copied ${n} URL${n === 1 ? "" : "s"}.`);
    } catch {
      setCopied("Copy failed. Your browser blocked clipboard access.");
    }
  }

  if (phase === "loading") return <p className="muted" role="status">Loading...</p>;
  if (phase === "locked") {
    return (
      <p className="banner" role="status">
        Not unlocked on this device. <Link href="/unlock">Paste your age identity</Link> to read your tabs.
      </p>
    );
  }
  if (phase === "error") return <p className="banner bad" role="alert">{error}</p>;
  if (!index || index.hosts.length === 0 || !avail) return <p className="muted">No tab snapshots found yet.</p>;

  const count = mode === "snapshot" ? shown.length : mergedShown.length;
  const total = mode === "snapshot" ? (doc?.tabs.length ?? 0) : merged.length;

  return (
    <>
      <div className="tabs-controls">
        {index.hosts.length > 1 && (
          <div className="row-ctl">
            <label htmlFor="host">Host</label>
            <select id="host" value={host} onChange={(e) => { setHost(e.target.value); setFrom(""); setTo(""); }}>
              {index.hosts.map((h) => <option key={h}>{h}</option>)}
            </select>
          </div>
        )}

        <fieldset className="range">
          <legend>Date range (local time)</legend>
          <div className="row-ctl">
            <label htmlFor="from">From</label>
            <input id="from" type="date" value={from} min={avail.min} max={to || avail.max} onChange={(e) => setFrom(e.target.value)} />
            <label htmlFor="to">To</label>
            <input id="to" type="date" value={to} min={from || avail.min} max={avail.max} onChange={(e) => setTo(e.target.value)} />
          </div>
          <div className="row-ctl">
            <button type="button" className="chip" onClick={() => { setFrom(avail.max); setTo(avail.max); }}>Latest day</button>
            <button type="button" className="chip" onClick={() => { setFrom(avail.min); setTo(avail.max); }}>All data</button>
          </div>
          <p className="small muted">
            Synced data: {avail.min} to {avail.max} ({avail.snapshots} snapshots). Older dates are not available.
          </p>
        </fieldset>

        <div className="days" role="group" aria-label="View">
          <button type="button" className="chip" aria-pressed={mode === "snapshot"} onClick={() => setMode("snapshot")}>One snapshot</button>
          <button type="button" className="chip" aria-pressed={mode === "seen"} onClick={() => setMode("seen")}>All tabs seen in range</button>
        </div>

        {mode === "snapshot" && snaps.length > 0 && current && (
          <div className="hour">
            <label htmlFor="snap">Snapshot: <strong>{label(current.day, current.hour)}</strong> ({pos + 1} of {snaps.length})</label>
            <input
              id="snap"
              type="range"
              min={0}
              max={snaps.length - 1}
              step={1}
              value={pos}
              onChange={(e) => setPos(Number(e.target.value))}
              aria-valuetext={`${label(current.day, current.hour)}, ${pos + 1} of ${snaps.length} snapshots`}
            />
          </div>
        )}

        <div className="row-ctl">
          <input type="search" aria-label="Search title or URL" placeholder="Search title or URL" value={query} onChange={(e) => setQuery(e.target.value)} />
          <button type="button" onClick={copyAll} disabled={count === 0}>Copy all URLs</button>
        </div>
        <p className="small muted" role="status">
          {copied || (total ? `${count} of ${total} ${mode === "seen" ? "distinct tabs" : "tabs"}` : "")}
          {mode === "seen" && snaps.length > 0 && ` across ${seenSnaps.length} snapshot${seenSnaps.length === 1 ? "" : "s"}`}
          {mode === "seen" && seenSnaps.length < snaps.length && ` (sampled from ${snaps.length}; narrow the range for every snapshot)`}
        </p>
      </div>

      {error && <p className="banner bad" role="alert">{error}</p>}
      {progress && <p className="muted" role="status">Decrypting {progress.done}/{progress.total}...</p>}
      {snaps.length === 0 && <p className="muted">No snapshots in this range.</p>}

      {mode === "snapshot" && doc && shown.length === 0 && <p className="muted">{doc.tabs.length === 0 ? "This snapshot has no tabs." : "No tabs match your search."}</p>}

      {mode === "snapshot" &&
        groups.map((b) => (
          <section className="group" key={b.browser} aria-label={b.browser}>
            <h2>{b.browser}</h2>
            {b.profiles.map((p) => (
              <div key={p.profile}>
                {p.windows.map((w) => (
                  <div key={w.window}>
                    <h3>{pname(b.browser, p.profile)} &middot; window {w.window + 1}</h3>
                    <ul className="tablist">
                      {w.tabs.map((t, i) => (
                        <li key={`${t.index}-${i}`}>
                          <div className="tab-title">
                            {t.title || t.url}
                            {t.pinned && <span className="badge">pinned</span>}
                          </div>
                          <div className="tab-host">{urlHost(t.url)}</div>
                          <TabLink url={t.url} />
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            ))}
          </section>
        ))}

      {mode === "seen" && (
        <ul className="tablist seen">
          {mergedShown.map((t) => (
            <li key={`${t.browser}|${t.profile}|${t.url}`}>
              <div className="tab-title">
                {t.title || t.url}
                {t.pinned && <span className="badge">pinned</span>}
              </div>
              <div className="tab-host">
                {urlHost(t.url)} &middot; {t.browser} / {pname(t.browser, t.profile)}
              </div>
              <TabLink url={t.url} />
              <div className="small muted">
                {t.firstSeen === t.lastSeen ? `seen ${labelAt(t.firstSeen)}` : `${labelAt(t.firstSeen)} → ${labelAt(t.lastSeen)}`} &middot; in {t.snapshots} snapshot{t.snapshots === 1 ? "" : "s"}
              </div>
            </li>
          ))}
        </ul>
      )}
      {mode === "seen" && !progress && merged.length > 0 && mergedShown.length === 0 && <p className="muted">No tabs match your search.</p>}
    </>
  );
}

/** Compact link text (no query/fragment); the full URL stays in the href and the tooltip. */
function TabLink({ url }: { url: string }) {
  return isSafeHref(url) ? (
    <a className="tab-link" href={url} target="_blank" rel="noopener noreferrer" title={url}>{shortUrl(url)}</a>
  ) : (
    <span className="tab-link muted">{shortUrl(url)}</span>
  );
}

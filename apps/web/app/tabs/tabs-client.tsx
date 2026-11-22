"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import type { BrowseTabsDoc } from "@boot/api-types";
import { decryptToJson, listKeys, loadIdentity, NotUnlockedError } from "@/lib/browse-client";
import { filterTabs, groupTabs, indexKeys, isSafeHref, lastDays, urlHost, urlsText, type TabsIndex } from "@/lib/browse-crypto";
import "./tabs.css";

type Phase = "loading" | "locked" | "ready" | "error";

export function TabsClient() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [error, setError] = useState("");
  const [index, setIndex] = useState<TabsIndex | null>(null);
  const [host, setHost] = useState("");
  const [day, setDay] = useState("");
  const [hour, setHour] = useState<number | null>(null);
  const [doc, setDoc] = useState<BrowseTabsDoc | null>(null);
  const [docBusy, setDocBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [copied, setCopied] = useState("");

  const days = useMemo(() => lastDays(7, new Date(), true), []);

  useEffect(() => {
    (async () => {
      if (!(await loadIdentity())) return setPhase("locked");
      try {
        const idx = indexKeys((await listKeys("tabs/")).map((o) => o.key), true);
        setIndex(idx);
        setHost(idx.hosts[0] ?? "");
        setDay(days.find((d) => idx.hosts[0] && idx.byHost[idx.hosts[0]]?.[d]) ?? days[0]);
        setPhase("ready");
      } catch (e) {
        setError((e as Error).message);
        setPhase("error");
      }
    })();
  }, [days]);

  const hours = useMemo(
    () => Object.keys(index?.byHost[host]?.[day] ?? {}).map(Number).sort((a, b) => a - b),
    [index, host, day],
  );

  // Default to the latest hour of the chosen day.
  useEffect(() => setHour(hours.length ? hours[hours.length - 1] : null), [hours]);

  const key = hour === null ? undefined : index?.byHost[host]?.[day]?.[hour];

  useEffect(() => {
    setDoc(null);
    if (!key) return;
    let live = true;
    setDocBusy(true);
    setError("");
    decryptToJson(key)
      .then((d) => live && setDoc(d))
      .catch((e: Error) => {
        if (!live) return;
        if (e instanceof NotUnlockedError) setPhase("locked");
        else setError(e.message);
      })
      .finally(() => live && setDocBusy(false));
    return () => {
      live = false;
    };
  }, [key]);

  const shown = useMemo(() => filterTabs(doc?.tabs ?? [], query), [doc, query]);
  const groups = useMemo(() => groupTabs(shown), [shown]);

  async function copyAll() {
    try {
      await navigator.clipboard.writeText(urlsText(shown));
      setCopied(`Copied ${shown.length} URL${shown.length === 1 ? "" : "s"}.`);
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

  if (!index || index.hosts.length === 0) return <p className="muted">No tab snapshots found yet.</p>;

  return (
    <>
      <div className="tabs-controls">
        {index.hosts.length > 1 && (
          <div className="row-ctl">
            <label htmlFor="host">Host</label>
            <select id="host" value={host} onChange={(e) => setHost(e.target.value)}>
              {index.hosts.map((h) => <option key={h}>{h}</option>)}
            </select>
          </div>
        )}
        <div className="days" role="group" aria-label="Day">
          {days.map((d) => {
            const has = !!index.byHost[host]?.[d];
            return (
              <button key={d} type="button" className="chip" aria-pressed={d === day} disabled={!has} onClick={() => setDay(d)}>
                {d.slice(5)}
              </button>
            );
          })}
        </div>
        {hours.length > 0 && hour !== null && (
          <div className="hour">
            <label htmlFor="hour">Hour (local time): <strong>{String(hour).padStart(2, "0")}:00</strong></label>
            <input
              id="hour"
              type="range"
              min={0}
              max={hours.length - 1}
              step={1}
              value={Math.max(0, hours.indexOf(hour))}
              onChange={(e) => setHour(hours[Number(e.target.value)])}
              aria-valuetext={`${String(hour).padStart(2, "0")}:00 local time, ${hours.indexOf(hour) + 1} of ${hours.length} snapshots`}
            />
          </div>
        )}
        <div className="row-ctl">
          <input type="search" aria-label="Search title or URL" placeholder="Search title or URL" value={query} onChange={(e) => setQuery(e.target.value)} />
          <button type="button" onClick={copyAll} disabled={shown.length === 0}>Copy all URLs</button>
        </div>
        <p className="small muted" role="status">{copied || (doc ? `${shown.length} of ${doc.tabs.length} tabs` : "")}</p>
      </div>

      {error && <p className="banner bad" role="alert">{error}</p>}
      {docBusy && <p className="muted" role="status">Decrypting...</p>}
      {hours.length === 0 && <p className="muted">No snapshots for this day.</p>}
      {doc && shown.length === 0 && <p className="muted">{doc.tabs.length === 0 ? "This snapshot has no tabs." : "No tabs match your search."}</p>}

      {groups.map((b) => (
        <section className="group" key={b.browser} aria-label={b.browser}>
          <h2>{b.browser}</h2>
          {b.profiles.map((p) => (
            <div key={p.profile}>
              {p.windows.map((w) => (
                <div key={w.window}>
                  <h3>{p.profile} &middot; window {w.window + 1}</h3>
                  <ul className="tablist">
                    {w.tabs.map((t, i) => (
                      <li key={`${t.index}-${i}`}>
                        <div className="tab-title">
                          {t.title || t.url}
                          {t.pinned && <span className="badge">pinned</span>}
                        </div>
                        <div className="tab-host">{urlHost(t.url)}</div>
                        {isSafeHref(t.url) ? (
                          <a className="tab-link" href={t.url} target="_blank" rel="noopener noreferrer">{t.url}</a>
                        ) : (
                          <span className="tab-link muted">{t.url}</span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          ))}
        </section>
      ))}
    </>
  );
}

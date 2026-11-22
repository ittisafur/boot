import { getHosts, SYNC_TAGS } from "@/lib/boot";
import { age, bytes, gib, percent, setState, STALE_AFTER_S, usageLevel } from "@/lib/status";

export const dynamic = "force-dynamic";

const LABEL = { ok: "ok", stale: "stale", failed: "failed", never: "never run" } as const;

export default async function Dashboard() {
  const res = await getHosts();
  const nowS = Math.floor(Date.now() / 1000);

  return (
    <>
      <h1>Hosts</h1>
      {res.ok && res.mock && <p className="banner">Mock data. WEB_TOKEN is not set, so these hosts are made up.</p>}
      {!res.ok && <p className="banner bad" role="alert">Could not load hosts: {res.error}</p>}
      {res.ok && res.data.length === 0 && <p className="muted">No host has reported yet. Run the sync client on a machine to see it here.</p>}
      <div className="grid">
        {res.ok &&
          res.data.map((h) => {
            const states = SYNC_TAGS.map((t) => setState(t, h.sets[t], nowS));
            const worst = states.includes("failed") ? "failed" : states.includes("stale") || states.includes("never") ? "stale" : "ok";
            return (
              <section key={h.host} className={`card ${worst}`} aria-label={h.host}>
                <div className="card-head">
                  <h2>{h.host}</h2>
                  <span className={`pill ${worst}`}>{worst === "ok" ? "all synced" : worst === "failed" ? "needs attention" : "behind"}</span>
                </div>
                <p className="muted">Last push {age(h.lastPushTs, nowS)}</p>
                {h.remote && (() => {
                  const pct = percent(h.remote.storedBytes, h.remote.budgetBytes);
                  return (
                    <div className={`usage ${usageLevel(pct)}`}>
                      <div className="usage-bar" role="progressbar" aria-label="Remote storage used" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.min(100, Math.round(pct))}>
                        <span style={{ width: `${Math.min(100, pct)}%` }} />
                      </div>
                      <p className="small muted">{gib(h.remote.storedBytes)} of {gib(h.remote.budgetBytes)}, measured {age(h.remote.measuredTs, nowS)}</p>
                    </div>
                  );
                })()}
                <ul className="sets">
                  {SYNC_TAGS.map((t, i) => {
                    const s = h.sets[t];
                    return (
                      <li key={t} title={`Stale after ${STALE_AFTER_S[t] >= 48 * 3600 ? `${STALE_AFTER_S[t] / 86400} d` : `${STALE_AFTER_S[t] / 3600} h`}`}>
                        <span className={`dot ${states[i]}`} aria-hidden />
                        <span className="tag">{t}</span>
                        <span className="muted small">{s?.sizeBytes !== undefined ? bytes(s.sizeBytes) : ""}</span>
                        <span className="when">{age(s?.lastRunTs ?? null, nowS)}</span>
                        <span className={`state ${states[i]}`}>{LABEL[states[i]]}</span>
                      </li>
                    );
                  })}
                </ul>
                {h.unpushedRepos && h.unpushedRepos.length > 0 && (
                  <p className="small">Unpushed commits: {h.unpushedRepos.join(", ")}</p>
                )}
              </section>
            );
          })}
      </div>
    </>
  );
}

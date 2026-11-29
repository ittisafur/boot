"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { clearIdentity, loadIdentity, saveIdentity } from "@/lib/browse-client";
import "../tabs/tabs.css";

export function UnlockClient({ demoIdentity }: { demoIdentity: string | null }) {
  const [state, setState] = useState<"loading" | "locked" | "unlocked">("loading");
  const [value, setValue] = useState("");
  const [msg, setMsg] = useState<{ bad: boolean; text: string } | null>(null);

  useEffect(() => {
    loadIdentity().then((id) => setState(id ? "unlocked" : "locked"));
  }, []);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const r = await saveIdentity(value);
    if (!r.ok) return setMsg({ bad: true, text: "That does not look like an age identity (AGE-SECRET-KEY-1...)." });
    setValue("");
    setState("unlocked");
    setMsg(r.persisted ? null : { bad: false, text: "Storage is unavailable here, so the identity is kept in memory until you close this tab." });
  }

  async function forget() {
    await clearIdentity();
    setState("locked");
    setMsg(null);
  }

  if (state === "loading") return <p className="muted" role="status">Checking...</p>;
  if (state === "unlocked") {
    return (
      <div className="unlock-box">
        <p role="status"><strong className="ok-text">Unlocked.</strong> Decryption happens in this browser only.</p>
        <div className="row-ctl">
          <Link href="/tabs">Browse tabs</Link>
          <button type="button" onClick={forget}>Forget identity</button>
        </div>
        {msg && <p className="small muted" role="status">{msg.text}</p>}
      </div>
    );
  }
  return (
    <form className="unlock-box" onSubmit={save}>
      <label htmlFor="identity">Age identity</label>
      <textarea id="identity" value={value} onChange={(e) => setValue(e.target.value)} autoComplete="off" autoCapitalize="off" spellCheck={false} required />
      <div className="row-ctl">
        <button type="submit" className="primary" disabled={!value.trim()}>Unlock</button>
        {demoIdentity && <button type="button" onClick={() => setValue(demoIdentity)}>Use the demo identity</button>}
      </div>
      {msg && <p role="alert" className={msg.bad ? "small bad-text" : "small muted"}>{msg.text}</p>}
    </form>
  );
}

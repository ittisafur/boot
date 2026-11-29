import { demoIdentity, isMockBrowse } from "@/lib/browse-server";
import { UnlockClient } from "./unlock-client";
import "../tabs/tabs.css";

export const dynamic = "force-dynamic";

export default async function UnlockPage() {
  const demo = isMockBrowse() ? await demoIdentity() : null;
  return (
    <>
      <h1>Unlock</h1>
      <p className="muted">
        Your browsing snapshots are encrypted on your PC. Paste your age identity (starts with <code>AGE-SECRET-KEY-1</code>) so
        this browser can decrypt them. It stays on this device, in this browser&apos;s storage, and is never sent to the server.
      </p>
      {demo && (
        <div className="banner demo-box">
          <p>
            Mock data. WEB_TOKEN is not set, so the snapshots are made up and encrypted to this throwaway demo identity,
            generated when the server started. It protects nothing and changes on every restart.
          </p>
          <code className="demo-identity">{demo}</code>
        </div>
      )}
      <UnlockClient demoIdentity={demo} />
    </>
  );
}

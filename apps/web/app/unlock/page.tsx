import { UnlockClient } from "./unlock-client";

export const dynamic = "force-dynamic";

export default function UnlockPage() {
  return (
    <>
      <h1>Unlock</h1>
      <p className="muted">
        Your browsing snapshots are encrypted on your PC. Paste your age identity (starts with <code>AGE-SECRET-KEY-1</code>) so
        this browser can decrypt them. It stays on this device, in this browser&apos;s storage, and is never sent to the server.
      </p>
      <UnlockClient />
    </>
  );
}

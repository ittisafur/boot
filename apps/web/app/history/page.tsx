import { HistoryClient } from "./history-client";

export const dynamic = "force-dynamic";

export default function HistoryPage() {
  return (
    <>
      <h1>History</h1>
      <p className="muted">
        Visited pages and bookmarks from encrypted daily snapshots (restic <code>history</code> tag).
      </p>
      <HistoryClient />
    </>
  );
}
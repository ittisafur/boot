/** Shared request/response types for boot-worker, apps/web and the `bak` client. */

export const SYNC_TAGS = ["learnings", "tabs", "history", "browsers", "works", "media", "databases", "downloads", "home"] as const;
export type SyncTag = (typeof SYNC_TAGS)[number];

export type SyncSetStatus = {
  /** unix seconds of the last local snapshot run, null if never */
  lastRunTs: number | null;
  /** exit code of that run (0 ok, 10 skipped) */
  lastRc: number | null;
  /** snapshots in the local restic repo for this tag (optional) */
  snapshots?: number;
  /** restic stored size of the latest snapshot in bytes (optional) */
  sizeBytes?: number;
};

/** POST /sync/status (bearer). Host id matches /^[A-Za-z0-9._-]{1,64}$/. Body <= 64 KiB. */
export type SyncReport = {
  host: string;
  /** ISO-8601 time the client built the report */
  at: string;
  /** unix seconds of the last successful R2 push, null if never */
  lastPushTs: number | null;
  sets: Partial<Record<SyncTag, SyncSetStatus>>;
  /** git repos with unpushed commits (from `bak status`), optional */
  unpushedRepos?: string[];
  /** client version string, optional */
  client?: string;
  /** R2 repo usage as measured by `bak` (optional) */
  remote?: RemoteStatus;
};

/** R2 backup repo usage; budgetBytes is BAK_REMOTE_BUDGET, measuredTs unix seconds. */
export type RemoteStatus = { storedBytes: number; budgetBytes: number; measuredTs: number };

/** Stored by the worker: the report plus when the server received it. */
export type StoredSyncReport = SyncReport & { receivedAt: string };

/** POST /sync/status -> 200 */
export type SyncStatusAck = { ok: true; receivedAt: string };
/** GET /sync/hosts (bearer) -> 200 */
export type SyncHostsResponse = { hosts: StoredSyncReport[] };

/** POST /web-login (bearer; the web Worker forwards the end-user IP in X-Web-Client-IP) */
export type WebLoginRequest = { password: string; code: string };
/** 200 {ok:true} | 401 {ok:false} | 429 {ok:false} with Retry-After. Never says which factor failed. */
export type WebLoginResponse = { ok: boolean };

/** GET /otp-status (bearer), already served by the worker */
export type OtpStatus = Record<string, unknown>;

// ---------------------------------------------------------------------------------------------------------------
// Browse index (phone access). Objects are age-encrypted ON THE PC to a public recipient; the Worker and R2 only ever
// see ciphertext; the browser decrypts with an identity the user pastes once. Keys match /^[A-Za-z0-9._\-\/]{1,200}$/
// without "..", "//" or a leading "/".
//   tabs/<host>/<YYYY-MM-DD>/<HH>.json.age   -> JSON of BrowseTabsDoc (after decryption)
//   history/<host>/<YYYY-MM-DD>.json.age    -> JSON of BrowseHistoryDoc (after decryption)
// Worker routes (boot-worker, bucket `ittisafur-browse`, binding BROWSE):
//   PUT    /browse/<key>        bearer only, body <= BROWSE_MAX_BYTES, 201 {ok:true,key,size}
//   DELETE /browse/<key>        bearer only, 200 {ok:true}
//   GET    /browse/<key>        bearer or WEB_TOKEN, raw ciphertext, supports Range, 404 if absent
//   GET    /browse?prefix=&limit=&cursor=   bearer or WEB_TOKEN -> BrowseListResponse
// ---------------------------------------------------------------------------------------------------------------

export const BROWSE_MAX_BYTES = 16 * 1024 * 1024;

export type BrowseTab = {
  /** "chrome" | "chromium" | "brave" | "vivaldi" | "edge" | "firefox" */
  browser: string;
  /** profile directory name, e.g. "Default" or "abc123.default-release" */
  profile: string;
  /** window index within the profile, 0-based */
  window: number;
  /** tab position within the window, 0-based */
  index: number;
  title: string;
  url: string;
  pinned: boolean;
  /** unix seconds the tab was last active, null if unknown */
  lastActiveTs: number | null;
};

/** Plaintext of tabs/<host>/<date>/<HH>.json.age */
/** Profile as the browser names it (Chrome `Local State`, Firefox profiles.ini). `profile` is the directory name used in BrowseTab. */
export type BrowseProfile = { browser: string; profile: string; name: string; user?: string };

export type BrowseTabsDoc = { version: 1; host: string; capturedTs: number; tabs: BrowseTab[]; /** absent in older snapshots */ profiles?: BrowseProfile[] };

export type BrowseHistoryVisit = {
  browser: string;
  profile: string;
  url: string;
  title: string;
  /** unix seconds */
  visitedTs: number | null;
  typed?: boolean;
};

export type BrowseHistoryBookmark = {
  browser: string;
  profile: string;
  title: string;
  url: string;
  folder?: boolean;
};

/** Plaintext of history/<host>/<YYYY-MM-DD>.json.age */
export type BrowseHistoryDoc = {
  version: 1;
  host: string;
  capturedTs: number;
  visits: BrowseHistoryVisit[];
  bookmarks: BrowseHistoryBookmark[];
};

export type BrowseListItem = { key: string; size: number; uploaded: string };
export type BrowseListResponse = { objects: BrowseListItem[]; truncated: boolean; cursor?: string };
export type BrowsePutResponse = { ok: true; key: string; size: number };

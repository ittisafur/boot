/** Shared request/response types for boot-worker, apps/web and the `bak` client. */

export const SYNC_TAGS = ["learnings", "tabs", "browsers", "works", "media"] as const;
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
};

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

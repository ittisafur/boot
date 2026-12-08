# boot: operations and protocol reference

The detailed reference for the two Workers in this repo: every route, the authenticator-code (TOTP) gate in front of
the secrets bundle, the lockout maths, backup phrases, diagnostics, the web login, the encrypted browse store and how
to deploy. For the overview, architecture and threat model see the [top-level README](../README.md).

## Hosts and storage

| Worker | Hostname | Bindings |
|---|---|---|
| `boot` ([`apps/boot-worker`](../apps/boot-worker/src/index.ts), Hono) | `boot.ittisafur.com` | R2 `ittisafur-boot` (`BUCKET`), R2 `ittisafur-browse` (`BROWSE`), Durable Object `OtpGuard` (`OTP_GUARD`) |
| `boot-web` ([`apps/web`](../apps/web), Next.js on OpenNext) | `app.boot.ittisafur.com` | static assets; calls `boot` at `BOOT_API_URL=https://boot.ittisafur.com` with `WEB_TOKEN` |

Both Workers are deployed on the `ittisafur.com` zone (minimum TLS version 1.2). `workers_dev` and preview URLs are
off for both Workers, so the custom domains are the only entry points.

R2 `ittisafur-boot` holds `secrets.age`, `state/<machine>/<key>.json` and `sync/<host>.json` (`bootstrap.sh` is
compiled into the Worker, not read from R2). R2 `ittisafur-browse` holds only age ciphertext (`tabs/...`,
`history/...`).

## Routes (`boot` Worker)

| Route | Auth | Purpose |
|---|---|---|
| `GET /`, `GET /bootstrap.sh` | public, rate-limited | the stage-0 installer ([`apps/installer/bootstrap.sh`](../apps/installer/bootstrap.sh), mirrored from the dotfiles repo; no secrets) |
| `GET/HEAD /secrets.age` | bearer **or** `X-Boot-OTP: <6-digit code or backup phrase>` | the age-encrypted secrets bundle |
| `PUT /secrets.age` (≤5 MB) | `Authorization: Bearer $BOOT_TOKEN` | publish the bundle from a trusted machine |
| `PUT /bootstrap.sh` | none | always `405`: the installer is compiled into the Worker; change it with a deploy (see [apps/installer](../apps/installer/README.md)) |
| `PUT /otp-backup-codes` (JSON ≤8 KB) | bearer | replace all single-use backup phrase hashes |
| `GET /otp-status` | bearer or `WEB_TOKEN` | OTP diagnostics |
| `POST /otp-unlock` | bearer only | lockout recovery (deliberately not in the `WEB_TOKEN` scope) |
| `GET/PUT /state/:machine/:key` (JSON ≤64 KB, names `[A-Za-z0-9._-]{1,64}`) | bearer | small per-machine state |
| `POST /sync/status` (JSON ≤64 KB) | bearer | backup status report from a machine |
| `GET /sync/hosts` | bearer or `WEB_TOKEN` | latest report of each host (max 100) |
| `POST /web-login` (JSON ≤4 KB) | bearer or `WEB_TOKEN` | password + TOTP check for the web UI |
| `GET /browse?prefix=&limit=&cursor=`, `GET /browse/<key>` (Range) | bearer or `WEB_TOKEN` | list and read browse ciphertext |
| `PUT /browse/<key>` (≤16 MiB), `DELETE /browse/<key>` | bearer | write and delete browse ciphertext |

Auth is default-deny: only `GET`/`HEAD` of `/` and `/bootstrap.sh` are public, and `/secrets.age` has its own gate.
Every other method and path, unknown ones included, needs a bearer before routing (401 otherwise). Hono serves `HEAD`
through the `GET` handlers, so `HEAD` follows the same rule. The bearer check hashes both sides with SHA-256 and
compares in constant time, so the token length does not leak; a configured token shorter than 16 characters never
matches. `WEB_TOKEN` is accepted only for the routes marked above, and for `/browse` only with `GET` (never `HEAD`,
`PUT`, `DELETE` or `POST`).

### Authenticator code (2FA) for the bundle

`/secrets.age` needs either the bearer (trusted machines) or a current TOTP code (RFC 6238, SHA-1, 30 s, 6 digits,
only the current and the previous step) in the `X-Boot-OTP` header. The seed is the base32 worker secret `TOTP_SECRET`
(`wrangler secret put TOTP_SECRET`); if it is unset or shorter than 10 bytes (80 bits) the code path always rejects.

Freshness window: a code is accepted only if it is from the server's current 30 s step or the one before, so it is at
most 60 s old (and never newer than the server's clock). A code from a future step is rejected: the server clock is
the authority, so a phone that runs ahead is refused instead of widening the window. Why: the old +-1 window let a
code be up to ~90 s old and valid 30 s early, which only helped an attacker. Consequence: the phone clock must be
within about 30 s of the server's (a phone that is behind by more than 30 s is rejected too). Server time is visible
via `GET /otp-status` (`serverTimeIso`) and the `Date` header of any response; the installer warns when the local
clock differs from that header by more than 20 s.

Both candidate steps are compared without an early exit. Replay protection: the guard stores the last accepted step,
and a code is only accepted for a step strictly greater than it, so each 30 s step opens the bundle at most once.

| Response | Meaning |
|---|---|
| 401 `code required` | no bearer and no `X-Boot-OTP` header |
| 401 `invalid code` | wrong code, or a time-step that was already used (replay) |
| 429 `locked` + `Retry-After` | 5 failed codes from one client (IPv4 address or IPv6 /64) within an hour, or the global caps (20 failed codes/hour, 100/24 h across all clients): the client, or the whole code path, is locked until the window clears |
| 200 | the bundle |

State (last accepted step, failure counters, locks, backup phrase hashes) lives in one global SQLite Durable Object,
`OtpGuard` (binding `OTP_GUARD`, `idFromName("global")`).

Lockout:
- Per client key (`CF-Connecting-IP`, normalised by `clientKey()` in
  [`packages/otp/src/clientkey.ts`](../packages/otp/src/clientkey.ts)): IPv4 is the full address, IPv6 is its /64
  prefix (so rotating addresses inside one /64 does not reset the counter), IPv4-mapped IPv6 is the IPv4, unparseable
  or missing is `local`. 5 failed codes per rolling hour lock that key for an hour. A valid code from another client
  still works.
- Global backstop across all clients: 20 failed codes per rolling hour lock the code path for everyone for an hour;
  100 per rolling 24 h lock it until the 24 h window clears (`Retry-After` capped at 24 h).
- Why: this bounds a brute force to ~100 guesses/day. With 10^6 codes and at most 2 valid at any moment that is
  ~0.02% per day, and the downloaded bundle still needs the age passphrase.
- Trade-off: a distributed attacker (many /64s) can trip the global caps and lock new-machine installs until the
  window clears. Trusted machines are unaffected because they use the bearer.
- Concurrency: the lock check, the verification and the failure accounting run inside
  `ctx.blockConcurrencyWhile`. Hashing awaits a non-storage promise, which does not hold the Durable Object's input
  gate, so without it a burst of parallel guesses could all pass the lock check before any failure was recorded.
  `test-local.sh` fires 40 parallel wrong guesses from one client and expects at most 5 answers of 401, the rest 429.
- Per-client rows older than an hour and global rows older than 24 h are pruned; at most 5000 client keys are tracked
  (oldest evicted).
- A replayed or already-used time-step counts as a failure. `HEAD /secrets.age` consumes a code like GET does.
- `POST /web-login` uses the same guard and the same counters, so failed web logins count toward the same caps.
- The lock only affects the code path; the bearer always works, so recovery from a lockout or a lost phone is: use the
  bearer from a trusted machine (or reset the seed with `wrangler secret put TOTP_SECRET`).

Diagnostics (never expose the seed, codes or client keys):
- `GET /otp-status` (bearer or `WEB_TOKEN`) returns `seedSet`, `seedBytes`, `seedValid`, `serverTimeIso`, `serverUnixSeconds`, `currentStep`,
  `windowSteps` (`[-1,0]`), `lastAcceptedStep`, `globalFailsLastHour`, `globalFailsLast24h`, `globalLockedUntilIso`, `lockedClientCount`,
  `trackedClientCount`, `backupCodesTotal`, `backupCodesRemaining` (numbers only). Use it to check clock skew, seed length and lock state.
- `POST /otp-unlock` (full bearer only) clears all failure rows, client locks and the global lock (the last accepted step is kept, so
  replay protection stays) and returns `{ok:true, cleared:{...}}`. This is the recovery for self-lockout, run from a trusted
  machine (`boot-otp-unlock` in the dotfiles). It is not in the `WEB_TOKEN` scope and the web UI cannot call it: lifting
  the locks removes the brute-force cap in front of `/secrets.age`, so a leaked web token must not be able to.

### Backup phrases (single-use alternative to the code)

`X-Boot-OTP` may instead carry a backup phrase (header max 100 chars). Normalisation, applied on both sides: trim,
lower-case, replace any run of spaces/underscores/hyphens with one `-`. A valid phrase is 6 words of `[a-z]{2,12}`
joined by `-` (e.g. `alpha-bravo-charlie-delta-echo-foxtrot`); anything else is `401 invalid code` without touching
the database. A header of exactly 6 digits is always treated as a TOTP code.

The server only stores hashes: table `backup_codes(salt, hash, used_at)` in `OtpGuard`. A row's `hash` is the
lower-case hex SHA-256 of the UTF-8 string `saltHex + ":" + normalizedPhrase` (`salt` is 32 hex chars). Verification
checks every unused row (max 20) in constant time per comparison. A match burns the row atomically (`used_at` set) and
succeeds like a valid TOTP; a used code is `401 invalid code`. With no rows it fails closed.

Failures (wrong or used phrase) share the exact failure accounting and lockout of TOTP failures (per-/64 5/hour,
global 20/hour and 100/24 h, 429 + `Retry-After`); a success counts as a success. The bearer stays exempt. Plaintext
phrases are never stored or logged: setup sends hashes, and a presented phrase is hashed immediately.

`PUT /otp-backup-codes` (bearer, body max 8 KB, `GET` not allowed) with
`{"codes":[{"salt":"<32 lower-hex>","hash":"<64 lower-hex>"}, ...]}` (0 to 20 entries) replaces ALL rows and clears used
flags; returns `{ok:true,count:N}` (400 on any malformed body). `POST /otp-unlock` never restores used codes.
[`apps/boot-worker/scripts/backup-hash.mjs`](../apps/boot-worker/scripts/backup-hash.mjs) computes hashes the same way
(`json <phrase>...` prints a ready request body with random salts).

Codes and seeds are never logged. The age passphrase is still required after download.

## Web login and sessions

`POST /web-login` takes `{"password": "...", "code": "..."}` and answers `200 {ok:true}`, `401 {ok:false}` or
`429 {ok:false}` with `Retry-After`. It never says which factor failed.

- The password is checked against `WEB_PASSWORD_HASH` (`pbkdf2-sha256$<iterations>$<saltB64>$<hashB64>`, 32-byte key,
  made by [`scripts/web-password-hash.mjs`](../apps/boot-worker/scripts/web-password-hash.mjs), which reads the
  password from stdin, never argv). Cloudflare's WebCrypto rejects PBKDF2 above 100000 iterations, so use at most
  that for the deployed Worker. An unset or malformed hash makes every login fail.
- The code goes through the same `OtpGuard.attempt` as the bundle, together with the password result: a wrong
  password with a valid code is one failure and does not consume the TOTP step or burn a backup phrase. Malformed
  codes still count as a failure.
- The client key is the end user's IP, forwarded by the web Worker in `X-Web-Client-IP`; that header is trusted only
  because the request carries a bearer. `CF-Connecting-IP` is ignored on this route.

The web Worker (`boot-web`) turns a successful login into a session cookie: `boot_session`, HMAC-SHA256 over an
expiry, signed with `SESSION_SECRET` (at least 16 chars), 12 h lifetime, `HttpOnly`, `SameSite=Strict`, `Secure` in
production. If `SESSION_SECRET` is missing in production no session can be created or verified, so nobody gets in.
The middleware checks the session on every path except `/login` and the PWA shell files (manifest, service worker,
offline page, icons); the `/api/browse` route handlers check it again, because route
handlers are reachable directly.

Mock mode: with `WEB_TOKEN` unset, the web UI shows clearly labelled made-up hosts, OTP numbers and tab snapshots.
The snapshots are encrypted to a throwaway demo identity that the server generates on first use and keeps in memory
for the life of the process (`demoIdentity()` in [`apps/web/lib/browse-server.ts`](../apps/web/lib/browse-server.ts));
the Unlock page shows it only in mock mode, so the unlock and decrypt path can be tried end to end. No key is stored
in the repo. The mock login (any password, code `000000`) exists only outside production.

## Sync status

`bak` ends each push with `POST /sync/status`: a `SyncReport` from
[`packages/api-types`](../packages/api-types/src/index.ts) with the host, the last push time, per-set run time, exit
code, snapshot count and size, repos with unpushed commits and the R2 usage against its budget. The Worker rebuilds
the object field by field (unknown keys dropped, host `[A-Za-z0-9._-]{1,64}`, set names from `SYNC_TAGS`, bounded
integers and string lengths, at most 200 repo names) and stores it as `sync/<host>.json` with `receivedAt`. The
dashboard marks a set stale after its own limit (3 h for learnings and tabs, 36 h for history and works, 7 d for
media, 14 d for browser profiles, which are only copied while the browser is closed).

`bak` is being ported from bash (dotfiles, now `bak-sh`) to Rust in [`crates/bak`](../apps/agent/crates/bak). The
Rust binary handles `push`, `report [--dry-run]`, `pending-bytes`, `shutdown-push`, `verify` and `heal` (client `bak/3`; bash sends
`bak/2`) and execs `$BAK_SH` with `BAK_SH_FALLBACK=1` for every other command. Both use the same state files and
flock files. The Rust side is stricter: `BAK_STATUS_URL` may only be `https://boot.ittisafur.com/sync/status`,
`BAK_SH` and `BAK_RESTIC` must be absolute paths, `BAK_KEEP_<TAG>` may only hold `--keep-*` pairs, an invalid number
warns and uses the default, and a timeout of `0` means none (as with `timeout 0`). One sample report,
[`packages/api-types/fixtures/sync-report.json`](../packages/api-types/fixtures/sync-report.json), pins the contract:
the Rust types round-trip it and `apps/boot-worker/scripts/test-local.sh` POSTs it.

These reports are plaintext metadata (hostnames, timestamps, sizes, repo paths); nothing in them is secret.

### Damaged backup data (`bak verify`, `bak heal`)

The machine has no ECC memory, so restic has written blobs that were already corrupt in RAM. It has happened twice:

- **Wrong content, valid encryption.** `restic copy` uploads these, and only `check --read-data` or prune notices.
  This is how the 2026-11-17 blob reached R2.
- **Broken encryption.** The copy then fails the same way every time. On 2026-12-08 this blocked the `works` tag
  until it was repaired.

`bak verify` reads every blob in the local repo (`restic check --read-data`, at low priority; 5 GB takes about 15 s).

| Exit code | Meaning |
|---|---|
| 0 | clean |
| 1 | damaged; the pack and blob ids are printed |
| 2 | could not run, for example because a backup holds a tag lock |

On success it writes `last-verify.ts`. It always writes `verify.rc`.

`bak heal` waits for every tag lock and `lock-remote`, then:

1. verifies;
2. copies each damaged pack into `<state>/quarantine/<timestamp>/` (never deleted; restic also leaves its own
   `pack-<id>` copy there);
3. runs `restic repair packs`, which keeps every intact blob;
4. backs up the affected files again from disk, under the tag `heal`. If a file is unchanged, its missing blobs come
   back and the old snapshots are whole again;
5. for files that are gone or changed on disk, restores them from the R2 snapshot that holds them and backs that up
   (`BAK_HEAL_REMOTE=0` turns this off);
6. runs `restic repair snapshots --forget` only for snapshots that still miss data. Those files are lost, and only
   those;
7. forgets the `heal` snapshots and verifies again.

It writes `<state>/heal-<timestamp>.log` and sends one notification that names any lost file.

| Exit code | Meaning |
|---|---|
| 0 | nothing lost |
| 1 | files lost, or data still damaged |
| 2 | could not run |

A damaged directory listing (tree blob) can't be rebuilt; heal reports it lost as `dir/`.

`bak push` uses both:

- It verifies before copying anything new, so a corrupt blob is not uploaded to R2.
- A copy that fails with a corruption error (`ciphertext verification failed`, `hash mismatch`, `Detected data
  corruption`) is not retried. Push runs `heal` once and retries that tag.
- The other tags keep pushing either way.
- A tag held for verification doesn't fail the push (exit 0), but the push doesn't count as successful: `last-push.ts`
  stays as it was, so the 24 h "not pushed" alert still fires if verification never gets to run.

| Setting | Default | Effect |
|---|---|---|
| `BAK_VERIFY` | `1` | `0` turns verification off |
| `BAK_VERIFY_MIN_INTERVAL` | `3600` | at most one verify per interval; new snapshots wait for the next one |
| `BAK_HEAL` | `1` | `0` only notifies |
| `BAK_HEAL_REMOTE` | `1` | `0` turns off healing from R2 |
| `BAK_HEAL_LOCK_WAIT` | `3600` s | how long heal waits for the locks |

Repeated damage points at hardware. Run memtest86+, test with XMP/DOCP off, and run `sudo btrfs scrub start -B
/home`.

## Browse store (tabs and history)

Keys: `tabs/<host>/<YYYY-MM-DD>/<HH>.json.age` (hourly, written by `boot-agent browse-push`) and
`history/<host>/<YYYY-MM-DD>.json.age` (daily, written by a dotfiles script). Dates and hours are UTC.

- Objects are encrypted on the PC to an age X25519 public recipient (`~/.tokens/.browse_recipient`). `boot-agent
  keygen` writes only the recipient (mode 0600) and prints the secret identity once, for the password manager.
- The Worker and both R2 buckets only see ciphertext. The browser decrypts with the identity the user pastes on the
  Unlock page; it is kept in IndexedDB on that device (memory only if storage is unavailable) and never sent anywhere.
- Key validation (Worker and web): `[A-Za-z0-9._\-/]{1,200}`, no `..`, no `//`, no leading `/`, no trailing `/`. The
  path is decoded once and the decoded value is validated, so `%2e%2e%2f` and `%2f%2f` are rejected.
- `GET /browse/<key>` supports one `Range: bytes=a-b`, `a-` or `-n` (206 with `Content-Range`, 416 when
  unsatisfiable). Responses are `Cache-Control: private, no-store`. Listing pages hold 100 keys by default, 1000 max.
- `boot-agent browse-push` skips the upload when the tab set and profile names hash the same as the last upload for
  that hour, and deletes this host's tab snapshots older than `--keep-days` (default 365).

## boot-agent

[`apps/agent/crates/agent`](../apps/agent/crates/agent) is a Rust CLI run from the backup schedule on each PC. It is one
member of the [`apps/agent`](../apps/agent) cargo workspace; the host-pinned HTTP client and the env/path helpers live
in [`crates/core`](../apps/agent/crates/core) (`boot-core`), shared with `bak` ([`crates/bak`](../apps/agent/crates/bak)).
Build with `cd apps/agent && cargo build --release --locked`; the binaries land in `apps/agent/target/release/`.

| Command | What it does |
|---|---|
| `boot-agent keygen [--recipient-file F] [--force]` | new age identity; writes only the public recipient, prints the secret once |
| `boot-agent tabs-json --stage DIR` | prints the extracted `BrowseTabsDoc` (debug aid, no network) |
| `boot-agent browse-push [--stage DIR] [--dry-run] [--keep-days N]` | extract, encrypt, upload, garbage-collect |

It reads Chromium-family session files (Chrome, Chromium, Brave, Vivaldi, Edge: SNSS `Sessions/Session_*`) and
Firefox `sessionstore-backups/recovery.jsonlz4` or `previous.jsonlz4` (mozLz4) from the backup staging copy, plus the profile names from
Chrome's `Local State` and Firefox's `profiles.ini`. Corrupt input is skipped, never a panic. The bearer
(`~/.tokens/.boot`) is only sent to exactly `https://boot.ittisafur.com`, with redirects disabled;
`BOOT_AGENT_ALLOW_URL_OVERRIDE=1` lifts that for tests. Other overrides: `BOOT_URL`, `BOOT_AGENT_RECIPIENT_FILE`,
`BOOT_AGENT_TOKEN_FILE`, `BAK_STATE_DIR`.

### Releases (bak and boot-agent)

[`.github/workflows/agent-release.yml`](../.github/workflows/agent-release.yml) builds both binaries statically for
`x86_64-unknown-linux-musl`. A push of a tag `agent-vX.Y.Z` runs `cargo test --locked`, the musl build, and checks that
the tag equals `[workspace.package] version` in [`apps/agent/Cargo.toml`](../apps/agent/Cargo.toml), that `file`
reports both binaries as static, and that `--version` prints that version. Then it publishes a GitHub release with
`bak-x86_64-linux-musl`, `boot-agent-x86_64-linux-musl` and `SHA256SUMS` (also printed in the build log). Running
the workflow by hand (`workflow_dispatch`) is a dry run: the same steps, the files are kept as a workflow artifact,
and no release is created.

```sh
# 1. bump [workspace.package] version in apps/agent/Cargo.toml, run cargo build so Cargo.lock follows (CI uses
#    --locked), commit both, push main
git tag agent-v0.2.0 && git push origin agent-v0.2.0      # 2. the workflow tests, builds and publishes
# 3. in the dotfiles repo, install/bak-release.env: BAK_RELEASE_VERSION=0.2.0 and the two digests from SHA256SUMS
#    (BAK_RELEASE_SHA256_BAK, BAK_RELEASE_SHA256_AGENT), then commit and push
```

The dotfiles installer (`93-backup.sh` tier 1 for `bak`, `95-boot-agent.sh` for `boot-agent`) downloads the pinned
assets, refuses any whose sha256 differs from the pin, and installs `bak` as `~/.local/libexec/bak/bak`. No Worker
deploy is needed: `bootstrap.sh` clones the dotfiles and reads the pin from the checkout. Undo on a machine:
`rm ~/.local/libexec/bak/bak`; the `bak` shim then falls back to the bash `bak-sh`.
[`.github/workflows/agent-ci.yml`](../.github/workflows/agent-ci.yml) runs the tests (with restic installed, so the
`bak` integration tests run) and `cargo clippy -- -D warnings` on every change under `apps/agent`.

## Use

`secrets-export` and `boot-otp-setup` are scripts in the
[dotfiles repo](https://github.com/ittisafur/dotfiles-arch).

```sh
# on a trusted machine (dotfiles repo)
secrets-export                                   # encrypts ~/.tokens ~/.env ssh key ... and PUTs it
apps/installer/sync-from-dotfiles.sh && pnpm --filter boot-worker run deploy   # ship a changed installer

# on a brand-new Omarchy machine
curl -fsSL https://boot.ittisafur.com | sh
```

The stage-0 script asks for the sudo password, then an authenticator code or backup phrase, then the bundle
passphrase (all from `/dev/tty`, so piping into `sh` works). After an accepted code the passphrase must be entered
within 60 s (3 tries). It refuses bundle members outside an allowlist (`.tokens`, `.ssh`, `.env`, ...), links in the
archive, and symlinked target directories; it passes secrets to `curl` through a stdin config, never argv, and sends a
saved bearer only to the pinned HTTPS host. Then it clones the dotfiles and runs their installer and tests.

## Local dev (no Cloudflare account needed)

```sh
pnpm install --frozen-lockfile && pnpm typecheck
pnpm --filter ./packages/otp test                    # clientKey + PBKDF2 unit assertions
pnpm --filter ./apps/web selftest                    # browse crypto, key validation, grouping
(cd apps/agent && cargo test --locked --workspace)   # parsers, age, push/GC, HTTP client against a mock server
bash apps/boot-worker/scripts/test-local.sh          # wrangler dev --local with test-only values; asserts the OTP gate and every route family
node apps/boot-worker/scripts/totp.mjs <BASE32_SEED> # current code for a seed (or $TOTP_SECRET)
pnpm --filter boot-web dev                           # web UI in mock mode on http://localhost:3000
```

`pnpm test` runs the `test` script of every package (the otp unit tests and `test-local.sh`).

## Deploying (manual)

```sh
# boot Worker (from apps/boot-worker)
wrangler r2 bucket create ittisafur-boot --location apac
wrangler r2 bucket create ittisafur-browse --location apac
wrangler secret put BOOT_TOKEN            # long random; also store as: token-set boot
wrangler secret put TOTP_SECRET           # base32 seed (see dotfiles boot-otp-setup)
wrangler secret put WEB_TOKEN             # long random, different from BOOT_TOKEN
wrangler secret put WEB_PASSWORD_HASH     # output of scripts/web-password-hash.mjs (<= 100000 iterations)
wrangler deploy                           # also applies the OtpGuard Durable Object migration

# web Worker (from apps/web)
wrangler secret put WEB_TOKEN             # same value as on the boot Worker
wrangler secret put SESSION_SECRET        # long random, at least 16 chars
pnpm run deploy                           # opennextjs-cloudflare build && deploy
```

Routing gotcha: the `ittisafur.com` zone also has a wildcard Worker route, `*.ittisafur.com/*`, for the personal
website, and Workers on routes run before a Custom Domain. Without exclusions the website would answer on the boot
hostnames. Two "no Worker" routes, `boot.ittisafur.com/*` and `app.boot.ittisafur.com/*`, created with the zone
routes API and no script, make those hostnames fall through to their Custom Domains. Any other non-website hostname
on the zone needs the same exclusion.

## Rate limiting

Two layers, neither of which the OTP lockout depends on (that lives in the Durable Object):

- Zone rate-limiting rule (one rule, the Free-plan limit): host `boot.ittisafur.com` and path in `/`,
  `/bootstrap.sh`, `/secrets.age`; counted per IP and Cloudflare data centre; more than 20 requests in 10 s blocks
  that client for 10 s. Because it covers `/secrets.age`, it also caps how fast one IP can try codes, independent of
  the lockout state. The authenticated upload paths (`/sync`, `/browse`, `/state`) are deliberately left out:
  `boot-agent` and `bak push` upload sequentially in bursts.
- Worker: a best-effort per-isolate counter on the public paths `/` and `/bootstrap.sh` (30 GETs per minute per IP,
  429 + `Retry-After: 60`). It is not shared across isolates or locations, so on its own it is not enforcement.

# boot — one-click bootstrap host

Hono worker for `boot.levantarlabs.com` (deployed). Backed by one R2 bucket (`levantar-boot`).

| Route | Auth | Purpose |
|---|---|---|
| `GET /`, `GET /bootstrap.sh` | public, rate-limited | the stage-0 installer (`apps/installer/bootstrap.sh`, synced from `~/dotfiles/install/bootstrap.sh`; no secrets) |
| `GET/HEAD /secrets.age` | bearer **or** `X-Boot-OTP: <6-digit code or backup phrase>` | the age-encrypted secrets bundle |
| `PUT /secrets.age` (≤5 MB), `PUT /bootstrap.sh` (≤512 KB) | `Authorization: Bearer $BOOT_TOKEN` | publish from a trusted machine |
| `PUT /otp-backup-codes` (JSON ≤8 KB) | bearer | replace all single-use backup phrase hashes |
| `GET/PUT /state/:machine/:key` (JSON ≤64 KB, names `[A-Za-z0-9._-]{1,64}`) | bearer | small per-machine state |

### Authenticator code (2FA) for the bundle

`/secrets.age` needs either the bearer (trusted machines) or a current TOTP code (RFC 6238, SHA-1, 30 s, 6 digits,
only the current and the previous step) in the `X-Boot-OTP` header. The seed is the base32 worker secret `TOTP_SECRET`
(`wrangler secret put TOTP_SECRET`); if it is unset or too short the code path always rejects.

Freshness window: a code is accepted only if it is from the server's current 30 s step or the one before, so it is at
most 60 s old (and never newer than the server's clock). A code from a future step is rejected: the server clock is
the authority, so a phone that runs ahead is refused instead of widening the window. Why: the old +-1 window let a
code be up to ~90 s old and valid 30 s early, which only helped an attacker. Consequence: the phone clock must be
within about 30 s of the server's (a phone that is behind by more than 30 s is rejected too). Server time is visible
via `GET /otp-status` (`serverTimeIso`, bearer) and the `Date` header of any response.

| Response | Meaning |
|---|---|
| 401 `code required` | no bearer and no `X-Boot-OTP` header |
| 401 `invalid code` | wrong code, or a time-step that was already used (replay) |
| 429 `locked` + `Retry-After` | 5 failed codes from one client (IPv4 address or IPv6 /64) within an hour, or the global caps (20 failed codes/hour, 100/24 h across all clients): the client, or the whole code path, is locked until the window clears |
| 200 | the bundle |

State (last accepted step, failure counters, locks) lives in one global SQLite Durable Object, `OtpGuard`
(binding `OTP_GUARD`).

Lockout:
- Per client key (`CF-Connecting-IP`, normalised): IPv4 is the full address, IPv6 is its /64 prefix (so rotating
  addresses inside one /64 does not reset the counter), IPv4-mapped IPv6 is the IPv4, unparseable or missing is `local`.
  5 failed codes per rolling hour lock that key for the rest of the hour. A valid code from another client still works.
- Global backstop across all clients: 20 failed codes per rolling hour lock the code path for everyone for the rest of
  that hour; 100 per rolling 24 h lock it until the 24 h window clears (`Retry-After` capped at 24 h).
- Why: this bounds a brute force to ~100 guesses/day. With ~1e6 codes and 2 valid per window that is ~0.03% per day,
  and the downloaded bundle still needs the age passphrase.
- Trade-off: a distributed attacker (many /64s) can trip the global caps and lock new-machine installs until the
  window clears. Trusted machines are unaffected because they use the bearer.
- Per-client rows older than an hour and global rows older than 24 h are pruned; at most 5000 client keys are tracked
  (oldest evicted).
- A replayed or already-used time-step counts as a failure. `HEAD /secrets.age` consumes a code like GET does.
- The lock only affects the code path; the bearer always works, so recovery from a lockout or a lost phone is: use the
  bearer from a trusted machine (or reset the seed with `wrangler secret put TOTP_SECRET`).

Diagnostics (bearer only, never expose the seed, codes or client keys):
- `GET /otp-status` returns `seedSet`, `seedBytes`, `seedValid`, `serverTimeIso`, `serverUnixSeconds`, `currentStep`,
  `windowSteps` (`[-1,0]`), `lastAcceptedStep`, `globalFailsLastHour`, `globalFailsLast24h`, `globalLockedUntilIso`, `lockedClientCount`,
  `trackedClientCount`, `backupCodesTotal`, `backupCodesRemaining` (numbers only). Use it to check clock skew, seed length and lock state.
- `POST /otp-unlock` clears all failure rows, client locks and the global lock (the last accepted step is kept, so
  replay protection stays) and returns `{ok:true, cleared:{...}}`. This is the recovery for self-lockout.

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
`scripts/backup-hash.mjs` computes hashes the same way.

Codes and seeds are never logged. The age passphrase is still required after download.

## Use

```sh
# on a trusted machine (dotfiles repo)
secrets-export                                   # encrypts ~/.tokens ~/.env ssh key ... and PUTs it
curl -X PUT -H "Authorization: Bearer $(cat ~/.tokens/.boot)" \
     --data-binary @~/dotfiles/install/bootstrap.sh https://boot.levantarlabs.com/bootstrap.sh

# on a brand-new Omarchy machine
curl -fsSL https://boot.levantarlabs.com | sh
```

## Local dev (no Cloudflare account needed)

```sh
pnpm install && pnpm typecheck && pnpm test   # monorepo: apps/boot-worker, packages/otp (apps/installer, apps/web come next)
apps/boot-worker/scripts/test-local.sh                 # starts wrangler dev --local with test-only values and asserts the OTP behaviour
node apps/boot-worker/scripts/totp.mjs <BASE32_SEED>   # current code for a seed (or $TOTP_SECRET)
```

## Deploying (manual, when you are ready)

```sh
wrangler r2 bucket create levantar-boot
wrangler secret put BOOT_TOKEN            # long random; also store as: token-set boot
wrangler secret put TOTP_SECRET           # base32 seed (see dotfiles boot-otp-setup)
wrangler deploy                           # also applies the OtpGuard Durable Object migration
```

Rate limiting in the worker is a best-effort per-isolate counter (30 GETs/min/IP). For real enforcement add a
Cloudflare WAF rate-limiting rule on the hostname.

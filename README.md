# boot — one-click bootstrap host

Hono worker for `boot.levantarlabs.com` (deployed). Backed by one R2 bucket (`levantar-boot`).

| Route | Auth | Purpose |
|---|---|---|
| `GET /`, `GET /bootstrap.sh` | public, rate-limited | the stage-0 installer (`~/dotfiles/install/bootstrap.sh`, contains no secrets) |
| `GET/HEAD /secrets.age` | bearer **or** `X-Boot-OTP: <6-digit code>` | the age-encrypted secrets bundle |
| `PUT /secrets.age` (≤5 MB), `PUT /bootstrap.sh` (≤512 KB) | `Authorization: Bearer $BOOT_TOKEN` | publish from a trusted machine |
| `GET/PUT /state/:machine/:key` (JSON ≤64 KB, names `[A-Za-z0-9._-]{1,64}`) | bearer | small per-machine state |

### Authenticator code (2FA) for the bundle

`/secrets.age` needs either the bearer (trusted machines) or a current TOTP code (RFC 6238, SHA-1, 30 s, 6 digits,
steps -1/0/+1) in the `X-Boot-OTP` header. The seed is the base32 worker secret `TOTP_SECRET`
(`wrangler secret put TOTP_SECRET`); if it is unset or too short the code path always rejects.

| Response | Meaning |
|---|---|
| 401 `code required` | no bearer and no `X-Boot-OTP` header |
| 401 `invalid code` | wrong code, or a time-step that was already used (replay) |
| 429 `locked` + `Retry-After` | 5 failed codes from one client IP within an hour (that IP locked for the hour), or 200 failed codes across all IPs (code path locked for everyone) |
| 200 | the bundle |

State (last accepted step, failure counters, locks) lives in one global SQLite Durable Object, `OtpGuard`
(binding `OTP_GUARD`).

Lockout:
- Per client (`CF-Connecting-IP`, `local` if absent): 5 failed codes per rolling hour lock that IP for the rest of the hour.
  A valid code from another IP still works, so one attacker cannot block legitimate installs (a single global
  counter would be an unauthenticated DoS).
- Global backstop: 200 failed codes per rolling hour across all IPs lock the code path for everyone until the hour is
  over. 200 guesses/hour against ~1e6 codes with 3 valid per window is negligible odds for an attacker, and it only
  trips under a distributed attack.
- Per-IP rows older than an hour are pruned and at most 5000 IPs are tracked (oldest evicted).
- A replayed or already-used time-step counts as a failure. `HEAD /secrets.age` consumes a code like GET does.
- The lock only affects the code path; the bearer always works, so recovery from a lockout or a lost phone is: use the
  bearer from a trusted machine (or reset the seed with `wrangler secret put TOTP_SECRET`).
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
npm install && npm run typecheck
scripts/test-local.sh                 # starts wrangler dev --local with test-only values and asserts the OTP behaviour
node scripts/totp.mjs <BASE32_SEED>   # current code for a seed (or $TOTP_SECRET)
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

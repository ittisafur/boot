<p align="center">
  <img src="docs/assets/cover.jpg" alt="Boot: rebuild my workstation with one command. Secrets stay encrypted and unlock only on my machine." width="100%" />
</p>

# boot

A one-command rebuild of my developer workstation (Omarchy, an Arch Linux setup). A fresh machine runs
`curl -fsSL https://boot.ittisafur.com | sh`. The script asks for an authenticator code from my phone (or a
single-use backup phrase) and uses it to download an age-encrypted bundle of tokens, SSH keys and env files. It
decrypts the bundle locally with a passphrase, then clones and installs my
[dotfiles](https://github.com/ittisafur/dotfiles-arch). The goal is a rebuild that needs no manual setup and never
copies secrets around by hand. The same deployment also runs a private dashboard, an installable PWA, that shows
backup health for every machine and lets me browse my synced browser tabs and history from my phone. Those are
decrypted in the phone's browser, so the server only ever stores ciphertext.

Stack: TypeScript on Cloudflare Workers (Hono; Next.js 15 / React 19 on OpenNext), a SQLite-backed Durable Object,
R2, a Rust CLI (`age`, `lz4_flex`, `reqwest`) and POSIX `sh`.

## Architecture

```mermaid
flowchart LR
    subgraph clients [Machines]
        NEW["New machine<br/>stage-0 bootstrap.sh"]
        PC["Trusted machines<br/>bak backups, boot-agent"]
        PHONE["Phone<br/>installable PWA"]
    end
    subgraph cf [Cloudflare]
        BOOT["boot Worker, Hono<br/>boot.ittisafur.com"]
        WEB["boot-web Worker, Next.js on OpenNext<br/>app.boot.ittisafur.com"]
        GUARD[("OtpGuard<br/>SQLite Durable Object<br/>replay state, lockouts")]
        R2[("R2 ittisafur-boot<br/>secrets.age, state,<br/>sync reports")]
        BROWSE[("R2 ittisafur-browse<br/>age ciphertext only")]
    end
    NEW -- "GET / (public)<br/>GET /secrets.age + X-Boot-OTP" --> BOOT
    PC -- "bearer: publish bundle,<br/>POST /sync/status, PUT /browse/*" --> BOOT
    PHONE -- "password + TOTP,<br/>then session cookie" --> WEB
    WEB -- "scoped WEB_TOKEN" --> BOOT
    BOOT --> GUARD
    BOOT --> R2
    BOOT --> BROWSE
```

Where encryption happens:

| Data | Encrypted on | Decrypted on | Workers and R2 see |
|---|---|---|---|
| Secrets bundle (`secrets.age`) | a trusted machine (age, passphrase/scrypt) | the new machine, after download | ciphertext |
| Tab and history snapshots | a trusted machine (age, X25519 public recipient) | the phone's browser, identity kept in IndexedDB | ciphertext, plus key names (host, date, hour) |
| Sync reports, per-machine state | not encrypted | n/a | plaintext metadata (hostnames, times, sizes) |

## Design decisions

**TOTP window `[-1, 0]`; the server clock is the authority.** A code is accepted for the server's current 30 s step or
the previous one, never a future one, so it is at most 60 s old. The guard stores the last accepted step and only
accepts a strictly newer one, so each step opens the bundle once. An earlier ±1 window accepted codes up to ~90 s old
and 30 s early, which only helped an attacker. The cost is that the phone clock must be within ~30 s of the server;
the installer warns when the response `Date` header differs from the local clock by more than 20 s.

**Per-client and global lockouts, and the denial of service they allow.** Failures are counted per IPv4 address or per
IPv6 /64, because one subscriber usually controls a whole /64 and rotating inside it must not reset the counter. 5
failures an hour lock that client. A global backstop (20 failures an hour, 100 a day) locks the code path for
everyone. That bounds brute force to ~100 guesses a day, about 0.02% against 10^6 codes with 2 valid. The trade-off
is deliberate: an attacker with many /64s can block new-machine installs for up to a day. That is acceptable because
recovery does not depend on the code path (next point). Two earlier designs, a single global lock (trivial DoS) and
keying on the full IPv6 address (bypassable inside a /64), were found in review and replaced; `git log` has the
reasoning. The accounting runs inside `blockConcurrencyWhile`. Durable Object input gates do not hold across
non-storage awaits such as `crypto.subtle`, so without it parallel guesses could all pass the lock check before the
first failure was written. The local suite fires 40 parallel guesses to check this.

**Bearer bypass for recovery.** Trusted machines send a bearer token and never touch the OTP guard, so a lockout, a lost
phone or a skewed clock never strands them. From a trusted machine, `POST /otp-unlock` clears the locks (replay state
is kept), and the TOTP seed can be rotated. Single-use backup phrases cover a new machine without the phone: 6 words,
stored as salted SHA-256, burned atomically, and subject to the same lockout.

**Ciphertext-only browse store, decrypted in the browser.** Tabs and history are encrypted on the PC to an age X25519
*public* recipient. The PC never holds the secret identity (`boot-agent keygen` prints it once, for the password
manager). The phone pastes it once and keeps it in IndexedDB, and decryption runs in the browser. The Workers and the
separate R2 bucket store and serve opaque bytes. What this costs: no server-side search, the phone downloads and
decrypts every snapshot it shows (long ranges are sampled to at most 240), and key names still reveal host names and
snapshot times.

**Scoped web token.** The web Worker never holds the full bearer. Its `WEB_TOKEN` works only for `GET /sync/hosts`,
`GET /otp-status`, `POST /web-login` and `GET` on `/browse`. It never works for the bundle, per-machine state,
backup codes, publishing, browse writes or `POST /otp-unlock`: clearing the OTP locks lifts the brute-force cap in
front of the bundle, so only the full bearer on a trusted machine can do it. The local suite asserts the denial on
every write route, on state and on the unlock.

**Fail closed.** Each missing or invalid setting disables its feature instead of opening it:
- A missing or short `TOTP_SECRET` (under 80 bits) rejects every code. An empty backup-code table means no phrase
  works.
- A missing or malformed `WEB_PASSWORD_HASH` fails every web login. Without `SESSION_SECRET` in production, no session
  can be created or verified. The mock login and the fixed dev session key exist only outside production.
- Routing is default-deny, `HEAD` and unknown paths included (an early version let `HEAD` past the bearer check). A
  configured bearer shorter than 16 characters never matches, and malformed phrases are rejected before the database.

**Credentials only go where they are meant to.** The installer sends a saved bearer only to the pinned HTTPS host. It
passes secrets to `curl` through stdin, never argv, and checks every tar member of the bundle against an allowlist,
refusing links and symlinked targets. `boot-agent` sends its bearer only to exactly `https://boot.ittisafur.com`, with
redirects disabled.

## Threat model

| An attacker who gets... | can | cannot |
|---|---|---|
| nothing but the public URL | read the stage-0 script (it holds no secrets); make 5 guesses an hour per IPv4 address or /64 and ~100 a day in total; trip the global cap and block new-machine installs for up to 24 h | download the bundle without a valid code or phrase |
| `secrets.age` | attack the age passphrase offline (scrypt) | read anything in it without the passphrase |
| the TOTP seed | download the bundle (see the row above) | skip the passphrase |
| read access to the R2 buckets | the bundle (see above); plaintext sync reports (hostnames, backup times and sizes, paths of repos with unpushed commits) and per-machine state; browse key names and sizes | decrypt tabs or history: the uploading PCs hold only the public recipient, and no server holds the identity |
| `WEB_TOKEN` | read sync reports and OTP counters; list and download browse ciphertext; choose `X-Web-Client-IP` on `/web-login`, which sidesteps the per-client lockout there (the global caps of 20 failures an hour and 100 a day still hold) | clear the OTP locks, download the bundle without a code, read state, write or delete any stored object, change backup codes, publish a script, decrypt browse data |
| a web session cookie (12 h) | part of what `WEB_TOKEN` exposes, through the UI | clear the OTP locks; decrypt browse data without the identity on that device |
| `BOOT_TOKEN`, or write access to bucket `ittisafur-boot` | replace the bundle with one my passphrase does not open (a failed install, not a takeover); with the token, also download the bundle without a code, read state and delete browse data | change `bootstrap.sh`: it is compiled into the Worker, so only a deploy with Cloudflare credentials can | decrypt the bundle or browse data offline, or forge a bundle that my passphrase opens |
| an unlocked phone browser | decrypt every tab and history snapshot (the identity stays in IndexedDB until "Forget identity") | download the bundle without a code |

Out of scope: a compromised trusted machine (it holds the bearer), and the Cloudflare account itself.
`curl | sh` trusts TLS and that account, and `bootstrap.sh` is not signed. The Worker's own rate limiter is per
isolate and best effort; a zone rate-limiting rule on the public paths does the real enforcement.

## Repository layout

| Path | Contents |
|---|---|
| [`apps/boot-worker`](apps/boot-worker) | Hono Worker: routes, default-deny auth, `OtpGuard` Durable Object; `scripts/` holds the local test suite and TOTP / hash helpers |
| [`apps/web`](apps/web) | Next.js on OpenNext: password + TOTP login, sync dashboard, tabs and history views, PWA, mock mode |
| [`apps/agent`](apps/agent) | Rust cargo workspace: [`crates/agent`](apps/agent/crates/agent) is `boot-agent` (Chromium SNSS and Firefox mozLz4 session parsers, profile names, age encryption, upload and retention); [`crates/core`](apps/agent/crates/core) holds the host-pinned HTTP client and env helpers; [`crates/bak`](apps/agent/crates/bak) is the `bak` backup tool, being ported from bash (`push`, `report`, `pending-bytes`, `shutdown-push`, and `verify`/`heal`, which find and repair damaged backup data, so far; other commands are handed to the bash `bak-sh`) |
| [`apps/installer`](apps/installer) | mirror of the stage-0 `bootstrap.sh`; the source of truth is the dotfiles repo |
| [`packages/otp`](packages/otp) | TOTP, base32, client-key normalisation (IPv4, IPv6 /64), backup-phrase hashing, PBKDF2 |
| [`packages/api-types`](packages/api-types) | request/response contract shared by both Workers and the clients |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | protocol and operator reference: every route, lockout maths, diagnostics, deploy |

## How it's tested

```sh
pnpm install --frozen-lockfile
pnpm typecheck                                # tsc --noEmit in every package
pnpm --filter ./packages/otp test             # clientKey (IPv4, IPv6 /64, mapped, malformed) and PBKDF2
pnpm --filter ./apps/web selftest             # age round trip, key and identity validation, grouping, date ranges
(cd apps/agent && cargo test --locked --workspace) # parsers on synthetic and truncated files, age, upload + retention against a mock server
bash apps/boot-worker/scripts/test-local.sh   # wrangler dev --local with test-only secrets, 200 HTTP assertions
```

`test-local.sh` needs no Cloudflare account. Every scenario starts from fresh Durable Object state, and the suite
covers:
- lockout per IPv4 address and per /64, a different /64 unaffected, the global hourly cap, the bearer working
  throughout
- the freshness window (steps -1 and 0 accepted, +1 and -2 rejected) and replay rejection
- status output that leaks no seed, code, client key or phrase hash, and unlock keeping replay state
- backup phrases: single use, normalisation, shared lockout, and 40 parallel guesses for codes and for phrases
- web login: both factors always checked, no burned code on a wrong password, per-client lock, fail-closed hash
- the `WEB_TOKEN` scope, sync report validation, and browse routes: Range, cursors, encoded path traversal, size cap

The 100-a-day global cap is not exercised locally, because it needs more than an hour of lock cycles.

## Run it locally

No Cloudflare account is needed.

```sh
pnpm install --frozen-lockfile

# boot Worker on http://127.0.0.1:8787 with throwaway values
cd apps/boot-worker
printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\n' local-dev-token-0123456789abcdef JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP > .dev.vars
pnpm dev

# second shell, in apps/boot-worker
curl -X PUT -H 'Authorization: Bearer local-dev-token-0123456789abcdef' --data-binary 'not a real bundle' http://127.0.0.1:8787/secrets.age
curl -i http://127.0.0.1:8787/secrets.age                     # 401 code required
SEED=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
curl -H "X-Boot-OTP: $(node scripts/totp.mjs $SEED)" http://127.0.0.1:8787/secrets.age   # the bundle
curl -H "X-Boot-OTP: $(node scripts/totp.mjs $SEED)" http://127.0.0.1:8787/secrets.age   # invalid code (replay)
```

Web UI in mock mode: `pnpm --filter boot-web dev`, open http://localhost:3000 and sign in with any password and the
code `000000`. The data is labelled mock data. To try the in-browser decryption, use the demo identity shown on the
Unlock page (a throwaway key the dev server generates on first use, see
[`apps/web/lib/browse-server.ts`](apps/web/lib/browse-server.ts); it protects nothing and changes on every restart),
then open Tabs.

Agent: `cd apps/agent && cargo run -p boot-agent -- tabs-json --stage <dir>` prints the tabs found under a copy of the browser
profile directories (`<dir>/.config/google-chrome/...`, `<dir>/.mozilla/firefox/...`), with no network access.

## Releases (bak and boot-agent)

Bump `[workspace.package] version` in [`apps/agent/Cargo.toml`](apps/agent/Cargo.toml) (and let `cargo build`
update `Cargo.lock`), commit, then tag and push `agent-vX.Y.Z`.
[`agent-release.yml`](.github/workflows/agent-release.yml) tests, checks that the tag matches the version, and
publishes static musl builds (`bak-x86_64-linux-musl`, `boot-agent-x86_64-linux-musl`) with `SHA256SUMS`. Running it
by hand (`workflow_dispatch`) is a dry run that keeps the files as a workflow artifact and creates no release. Then
copy the version and the two digests into the dotfiles pin `install/bak-release.env` (`BAK_RELEASE_VERSION`,
`BAK_RELEASE_SHA256_BAK`, `BAK_RELEASE_SHA256_AGENT`); the installer (`93-backup.sh` tier 1, `95-boot-agent.sh`)
downloads and sha256-verifies them, `bak` into `~/.local/libexec/bak/bak`. No Worker deploy is needed. Undo:
`rm ~/.local/libexec/bak/bak` and the `bak` shim falls back to the bash `bak-sh`. Details in
[docs/OPERATIONS.md](docs/OPERATIONS.md#releases-bak-and-boot-agent).

## More

- [docs/OPERATIONS.md](docs/OPERATIONS.md): the full protocol and operator reference.
- [ittisafur/dotfiles-arch](https://github.com/ittisafur/dotfiles-arch): the dotfiles the installer applies, the
  source of `bootstrap.sh`, and the backup tool (`bak`) that reports to `/sync/status`.
- [apps/installer/README.md](apps/installer/README.md): how the installer mirror is kept in sync.

License: [MIT](LICENSE).

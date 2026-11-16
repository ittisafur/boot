# boot — one-click bootstrap host

Hono worker for `boot.levantarlabs.com` (not deployed yet). Backed by one R2 bucket (`levantar-boot`).

| Route | Auth | Purpose |
|---|---|---|
| `GET /`, `GET /bootstrap.sh` | public, rate-limited | the stage-0 installer (`~/dotfiles/install/bootstrap.sh`, contains no secrets) |
| `GET /secrets.age` | public, rate-limited | the age-encrypted secrets bundle |
| `PUT /secrets.age` (≤5 MB), `PUT /bootstrap.sh` (≤512 KB) | `Authorization: Bearer $BOOT_TOKEN` | publish from a trusted machine |
| `GET/PUT /state/:machine/:key` (JSON ≤64 KB, names `[A-Za-z0-9._-]{1,64}`) | bearer | small per-machine state |

The bundle is downloadable by anyone who knows the URL, so its only protection is the age passphrase:
use 6+ random words (`secrets-export` lets age generate one if you leave the prompt empty).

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
wrangler dev --local --port 8799 --persist-to /tmp/boot-state --var BOOT_TOKEN:some-long-dummy-token
```

## Deploying (manual, when you are ready)

```sh
wrangler r2 bucket create levantar-boot
wrangler secret put BOOT_TOKEN            # long random; also store as: token-set boot
# add the routes entry from wrangler.jsonc, then:
wrangler deploy
```

Rate limiting in the worker is a best-effort per-isolate counter (30 GETs/min/IP). For real enforcement add a
Cloudflare WAF rate-limiting rule on the hostname.

# apps/installer

The stage-0 script that the boot Worker serves at `GET /` and `GET /bootstrap.sh`:

```sh
curl -fsSL https://boot.ittisafur.com | sh
```

`bootstrap.sh` in this directory is a mirror. The source of truth is `install/bootstrap.sh` in the
[dotfiles repo](https://github.com/ittisafur/dotfiles-arch/blob/main/install/bootstrap.sh), checked out at `~/dotfiles`.
To change the script, edit it there and commit. Then, from the root of this repo:

```sh
apps/installer/sync-from-dotfiles.sh                   # copy it here (sh -n check, prints the sha256); DOTFILES_DIR overrides ~/dotfiles
pnpm --filter boot-worker run deploy                   # the Worker bundles this file and serves it
```

The script is compiled into the `boot` Worker (a wrangler `Text` module), not stored in R2, so replacing what a new
machine pipes into `sh` needs a deploy with Cloudflare credentials: neither the bearer nor write access to the bucket
can change it. `GET /bootstrap.sh` returns the same bytes as this file at the deployed commit, with their SHA-256 in
the `X-Bootstrap-SHA256` header, so it can be checked against the repo:

```sh
curl -fsSL https://boot.ittisafur.com | sha256sum   # equals: sha256sum apps/installer/bootstrap.sh
```

What the script does, in order (details in [docs/OPERATIONS.md](../../docs/OPERATIONS.md#use)):

1. Gets sudo once and installs `age`, `git`, `stow`, `rclone` and `github-cli` (it targets Omarchy).
2. Downloads `secrets.age`. A saved bearer is used only for the pinned HTTPS host; otherwise the script asks for an
   authenticator code or backup phrase on `/dev/tty` (3 attempts). The passphrase has to follow within 60 s of an
   accepted code. Bundle members are checked against an allowlist; links and symlinked targets are refused.
3. Logs `gh` in with the GitHub token from the bundle and clones the dotfiles.
4. Runs the dotfiles installer and its test suite.

Environment overrides (`BOOT_URL`, `BOOT_OTP`, `BOOTSTRAP_SKIP`, `BOOTSTRAP_BUNDLE`, ...) are listed at the top of the
script.

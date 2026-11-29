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
boot-publish                                           # dotfiles tool: PUT /bootstrap.sh with the bearer
BOOT_SCRIPT=apps/installer/bootstrap.sh boot-publish   # or publish this copy instead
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

#!/bin/sh
# Stage 0 — one-click entry for a brand-new Omarchy machine.
#
#   curl -fsSL https://boot.ittisafur.com | sh
#
# Asks for: the sudo password, an authenticator code, then the secrets-bundle passphrase (via /dev/tty,
# so piping this script into sh is fine). Then: restores ~/.tokens, ~/.env, SSH keys and the
# private overlay (~/.config/dotfiles/private), clones the dotfiles repo using the GitHub token
# from the bundle (never placed in a URL), runs FORCE=1 ./install/main.sh and ./install/test.sh.
#
# Env overrides (mostly for tests):
#   BOOT_URL=https://boot.ittisafur.com   where the secrets bundle lives
#   DOTFILES_REPO=https://github.com/ittisafur/dotfiles-arch.git
#   DOTFILES_DIR=$HOME/dotfiles
#   BOOTSTRAP_SKIP="pkgs import gh clone run"   any of these steps, space separated
#   BOOTSTRAP_BUNDLE=FILE                       use a local bundle instead of BOOT_URL
#   BOOT_OTP=123456                             authenticator code or a backup phrase (else prompted; ~/.tokens/.boot bearer skips it)
#   BOOT_PASSPHRASE_DEADLINE=60                 seconds allowed for the passphrase after an accepted code (not for the bearer)
#   BOOT_PASSPHRASE_FILE=FILE                   rig runs only: take the passphrase from FILE (first line) instead of the
#                                               /dev/tty prompt (age batchpass plugin, else a python3 pty); 3 tries and the
#                                               60 s deadline logic unchanged. Unset: normal prompt.
#
# Manual by nature afterwards: gcloud auth login (once per account), bw login / op signin,
# one re-login for the docker group.

set -eu
umask 077

BOOT_URL=${BOOT_URL:-https://boot.ittisafur.com}
BOOT_PASSPHRASE_DEADLINE=${BOOT_PASSPHRASE_DEADLINE:-60}  # seconds to enter the passphrase after an accepted code
CODE_AT=
DOTFILES_REPO=${DOTFILES_REPO:-https://github.com/ittisafur/dotfiles-arch.git}
DOTFILES_DIR=${DOTFILES_DIR:-$HOME/dotfiles}
BOOTSTRAP_SKIP=${BOOTSTRAP_SKIP:-}

log() { printf '%s\n' "$*"; }
warn() { printf 'warn: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# Wrong-attempt lines: quirky on the first miss, serious by the third. (nag_sudo / nag_otp take the attempt number.)
nag_sudo() { case "$1" in
  1) echo "Your password will not echo: that is shyness, not a bug. sudo allows 3 tries; after that I stop so nothing is left half-installed." ;;
  *) echo "Three misses. Stopping here so nothing is left half-installed; rerun once you have the password (an account lockout may need a few minutes to clear)." ;;
esac; }
nag_pass() { case "$1" in
  1) echo "The passphrase and the bundle disagree. Typos happen to the best of us; once more." ;;
  2) echo "Second miss. Check caps lock and the keyboard layout; the 60-second window is still ticking." ;;
  *) echo "Third miss. Not unlocking this way; stopping. Start over for a fresh code, with the right passphrase in hand." ;;
esac; }
nag_otp() { case "$1" in
  1) echo "Nope. Even good thumbs fumble six digits; the next code lands within 30 seconds." ;;
  2) echo "Second miss. Check the clock on your phone and on this machine; a skewed clock rejects correct codes." ;;
  *) echo "Third miss. Downloads lock after repeated wrong codes, so I'm stopping; check the time on your phone and start again." ;;
esac; }

# Stock sudo gives 3 tries (one pam_faillock strike each); replacing its retry loop costs two strikes per miss, so we only frame it.
sudo_ask() {
  sudo -n -v 2>/dev/null && return 0
  log "$(nag_sudo 1)"
  sudo -v
}
skip() { for _s in $BOOTSTRAP_SKIP; do [ "$_s" = "$1" ] && return 0; done; return 1; }

KEEPALIVE_PID=
cleanup() {
  [ -n "$KEEPALIVE_PID" ] && kill "$KEEPALIVE_PID" 2>/dev/null || true
  [ -n "${TMPD:-}" ] && rm -rf "$TMPD"
}
trap cleanup EXIT INT TERM

# ---- 1. sudo + packages ------------------------------------------------------
if skip pkgs; then
  log "skip: pkgs"
else
  command -v sudo >/dev/null 2>&1 || die "sudo missing"
  log "==> sudo (needed once; kept alive for the whole run)"
  sudo_ask || die "$(nag_sudo 3)"
  ( while :; do sleep 50; sudo -n -v 2>/dev/null || exit 0; done ) &
  KEEPALIVE_PID=$!
  command -v omarchy >/dev/null 2>&1 || die "this installer targets Omarchy (omarchy CLI not found)"
  log "==> base packages"
  # A fresh Omarchy image ships without pacman sync databases ("target not found: age"): refresh once.
  if ! { [ -e /var/lib/pacman/sync/core.db ] && [ -e /var/lib/pacman/sync/extra.db ]; }; then
    log "refreshing pacman databases"
    sudo pacman -Sy --noconfirm || warn "pacman -Sy failed"
  fi
  for _p in age git stow rclone github-cli; do
    if pacman -Q "$_p" >/dev/null 2>&1; then log "present: $_p"; else omarchy pkg add "$_p" || die "failed to install $_p"; fi
  done
fi

command -v age >/dev/null 2>&1 || die "age is required"
command -v curl >/dev/null 2>&1 || die "curl is required"

# ---- 2. restore secrets (same rules as bin/.local/bin/secrets-import) -------------
# Download the bundle: bearer from ~/.tokens/.boot when present (trusted machine), else an
# authenticator code or single-use backup phrase (env BOOT_OTP, or prompted from /dev/tty; 3 attempts). Secrets go to
# curl through a stdin config, never argv.
# The bearer is only ever sent to https://<pinned boot host> (or the host named in
# BOOT_ALLOW_BEARER_HOST for a self-hosted worker): https only, no userinfo, port empty/443,
# exact host match. Anything else (http://, localhost, look-alikes) uses the authenticator code.
bearer_url_ok() { # $1 url
  case "$1" in *[[:space:]\\]*|*[[:cntrl:]]*) return 1 ;; esac
  case "$1" in https://*) ;; *) return 1 ;; esac
  _r=${1#https://}; _a=${_r%%[/?#]*}
  case "$_a" in *@*|*\[*|'') return 1 ;; esac
  case "$_a" in
    *:*) _h=${_a%%:*}; _p=${_a#*:}
         case "$_p" in ''|443) ;; *) return 1 ;; esac ;;
    *) _h=$_a ;;
  esac
  _h=$(printf '%s' "$_h" | tr 'A-Z' 'a-z')
  _allow=boot.ittisafur.com
  [ "$_h" = "$_allow" ] && return 0
  [ -n "${BOOT_ALLOW_BEARER_HOST:-}" ] && [ "$_h" = "$(printf '%s' "$BOOT_ALLOW_BEARER_HOST" | tr 'A-Z' 'a-z')" ] && return 0
  return 1
}

# Clock skew vs the server (Date: header of the same response); warning only.
clock_check() { # $1 headers file
  _d=$(grep -i '^date:' "$1" 2>/dev/null | head -n 1 | tr -d '\r' | cut -d: -f2- | sed 's/^ *//')
  [ -n "$_d" ] || return 0
  _s=$(date -d "$_d" +%s 2>/dev/null) || return 0
  _l=$(date +%s); _k=$((_s - _l)); [ "$_k" -ge 0 ] || _k=$((0 - _k))
  [ "$_k" -le 20 ] || warn "your clock differs from the server by $_k s; codes may be rejected (timedatectl set-ntp true)"
  return 0
}

# One decrypt attempt: $1/secrets.age -> $1/bundle.tar. age reads the passphrase from /dev/tty, unless
# BOOT_PASSPHRASE_FILE names a readable file (rig runs only): then age's batchpass plugin reads its
# first line via fd 3, or, without the plugin, a python3 pty types it for plain `age -d`. The value
# is never in argv. Unset or unreadable: the normal prompt.
age_dec() { # $1 dir
  if [ -n "${BOOT_PASSPHRASE_FILE:-}" ]; then
    if [ -r "$BOOT_PASSPHRASE_FILE" ]; then
      if command -v age-plugin-batchpass >/dev/null 2>&1; then
        AGE_PASSPHRASE_FD=3 age -d -j batchpass -o "$1/bundle.tar" "$1/secrets.age" 3<"$BOOT_PASSPHRASE_FILE"; return
      elif command -v python3 >/dev/null 2>&1; then
        python3 -I -c 'import os, pty, select, sys, time
pw = open(sys.argv[1], "rb").read().split(b"\n")[0].rstrip(b"\r")
want = int(sys.argv[2]); cmd = sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
sent = 0; buf = b""
while True:
    if not select.select([fd], [], [], 60)[0]:
        os.kill(pid, 9); break
    try: d = os.read(fd, 4096)
    except OSError: break
    if not d: break
    buf += d
    if sent < want and b"assphrase" in buf:
        time.sleep(0.05); os.write(fd, pw + b"\n"); sent += 1; buf = b""
st = os.waitpid(pid, 0)[1]
sys.exit(os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st))' "$BOOT_PASSPHRASE_FILE" 1 age -d -o "$1/bundle.tar" "$1/secrets.age"; return
      fi
      warn "BOOT_PASSPHRASE_FILE: neither age-plugin-batchpass nor python3 found; prompting"
    else
      warn "BOOT_PASSPHRASE_FILE is not readable; prompting"
    fi
  fi
  age -d -o "$1/bundle.tar" "$1/secrets.age"
}

# Allowlist for bundle members (names as listed by tar, trailing / stripped). Same function in
# install/bootstrap.sh and bin/.local/bin/secrets-import; install/tests/secrets.sh fails if they drift.
bundle_path_ok() { # $1 member name
  case "/$1/" in */../*) return 1 ;; esac
  # In case patterns * also matches '/', so refuse nesting under .ssh/.cloudflared first.
  case "$1" in .ssh/*/*|.cloudflared/*/*) return 1 ;; esac
  case "$1" in
    .tokens|.tokens/*|.env|.pgpass|.my.cnf|.cloudflared|.cloudflared/*) return 0 ;;
    .ssh|.ssh/config|.ssh/known_hosts|.ssh/authorized_keys|.ssh/google_compute_engine|.ssh/google_compute_engine.pub) return 0 ;;
    .ssh/id_*|.ssh/*.pem) return 0 ;;
    .config/dotfiles/private|.config/dotfiles/private/*) return 0 ;;   # private overlay: any depth
  esac
  return 1
}

# Decrypt with the passphrase deadline: when an authenticator code was accepted (CODE_AT set),
# the passphrase must be entered within BOOT_PASSPHRASE_DEADLINE (default 60) s of that moment.
# The bearer/file paths have no deadline. On timeout or failure the bundle copy is deleted.
decrypt_bundle() { # $1 dir holding secrets.age; up to 3 passphrase tries, all inside the 60 s window that follows a code
  _dl=${BOOT_PASSPHRASE_DEADLINE:-60}; _pa=0
  if [ -z "$CODE_AT" ]; then
    while :; do
      _pa=$((_pa + 1))
      age_dec "$1" && return 0
      [ "$_pa" -lt 3 ] || die "$(nag_pass 3)"
      warn "$(nag_pass "$_pa") ($_pa/3)"
    done
  fi
  log "Enter the passphrase within $_dl s of the code being accepted (3 tries inside that window)"
  command -v timeout >/dev/null 2>&1 || warn "timeout not found; the $_dl s passphrase deadline is not enforced"
  while :; do
    _left=$((_dl - ($(date +%s) - CODE_AT)))
    if [ "$_left" -le 0 ]; then
      rm -f "$1/secrets.age" "$1/secrets.age.hdr" "$1/bundle.tar"
      die "too slow: start over, a new authenticator code is needed"
    fi
    _pa=$((_pa + 1)); _rc=0
    if [ -z "${BOOT_PASSPHRASE_FILE:-}" ] && command -v timeout >/dev/null 2>&1; then
      timeout --foreground "$_left" age -d -o "$1/bundle.tar" "$1/secrets.age" || _rc=$?
    else
      age_dec "$1" || _rc=$?
    fi
    [ "$_rc" -ne 0 ] || return 0
    if [ "$_rc" -eq 124 ]; then
      rm -f "$1/secrets.age" "$1/secrets.age.hdr" "$1/bundle.tar"
      die "too slow: start over, a new authenticator code is needed"
    fi
    if [ "$_pa" -ge 3 ]; then
      rm -f "$1/secrets.age" "$1/secrets.age.hdr" "$1/bundle.tar"
      die "$(nag_pass 3)"
    fi
    warn "$(nag_pass "$_pa") ($_pa/3)"
  done
}

# Backup phrases (single use): 6 words [a-z]{2,12} joined by '-'. Normalise like the worker does:
# trim, lower-case, runs of spaces/underscores/hyphens -> one '-'. Never printed.
norm_code() { # $1 raw input
  printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s/[ _-][ _-]*/-/g'
}
phrase_ok() { # $1 normalised
  [ "${#1}" -le 100 ] && printf '%s\n' "$1" | grep -Eq '^[a-z]{2,12}(-[a-z]{2,12}){5}$'
}

fetch_bundle() { # $1 url, $2 dest
  _url=$1; _out=$2; _tok="$HOME/.tokens/.boot"; _try=0; _bearer=0; _kind=; CODE_AT=
  if [ -s "$_tok" ] && [ -r "$_tok" ]; then
    if bearer_url_ok "$_url"; then _bearer=1
    else warn "not sending the saved bearer to this URL (only https://boot.ittisafur.com); using an authenticator code"; fi
  fi
  while :; do
    if [ "$_bearer" -eq 1 ]; then
      _hc=$(printf 'header = "Authorization: Bearer %s"\n' "$(tr -d '\n' <"$_tok")" \
        | curl -sS --proto '=https' --proto-redir '=https' -K - -D "$_out.hdr" -o "$_out" -w '%{http_code}' "$_url") || die "could not reach $_url"
    else
      _code=${BOOT_OTP:-}; BOOT_OTP=
      if [ -z "$_code" ]; then
        ( : </dev/tty ) 2>/dev/null || die "no terminal for the authenticator code (set BOOT_OTP=123456)"
        printf 'Authenticator code (or a backup phrase): ' >/dev/tty
        IFS= read -r _code </dev/tty || die "no authenticator code entered"
      fi
      _code=$(norm_code "$_code"); _kind=totp
      case "$_code" in
        [0-9][0-9][0-9][0-9][0-9][0-9]) ;;
        *) if phrase_ok "$_code"; then _kind=phrase; else
             _try=$((_try + 1)); [ "$_try" -lt 3 ] || die "$(nag_otp 3)"
             warn "$(nag_otp "$_try") (6-digit code or 6-word backup phrase; $_try/3)"; continue
           fi ;;
      esac
      _hc=$(printf 'header = "X-Boot-OTP: %s"\n' "$_code" \
        | curl -sS --proto '=https' --proto-redir '=https' -K - -D "$_out.hdr" -o "$_out" -w '%{http_code}' "$_url") || die "could not reach $_url"
    fi
    case "$_hc" in
      200) CODE_AT=
           if [ "${_kind:-}" = phrase ] && [ "$_bearer" -eq 0 ]; then log "backup phrase used (it is now burned); run boot-otp-setup --codes-only on a trusted machine to make new ones"; fi
           if [ "$_bearer" -eq 0 ]; then CODE_AT=$(date +%s); clock_check "$_out.hdr"; fi
           rm -f "$_out.hdr"; return 0 ;;
      429) _ra=$(grep -i '^retry-after:' "$_out.hdr" | tr -d '\r' | cut -d: -f2- | tr -d ' ')
           die "downloads are locked after too many wrong codes; retry in ${_ra:-?} seconds (or use a machine with ~/.tokens/.boot)" ;;
      401) if [ "$_bearer" -eq 1 ]; then
             warn "the saved bearer token was rejected; falling back to an authenticator code"; _bearer=0; continue
           fi
           _try=$((_try + 1))
           [ "$_try" -lt 3 ] || die "$(nag_otp 3)"
           warn "$(nag_otp "$_try") ($_try/3)" ;;
      *) die "download failed: HTTP $_hc from $_url" ;;
    esac
  done
}

import_secrets() {
  TMPD=$(mktemp -d)
  if [ -n "${BOOTSTRAP_BUNDLE:-}" ]; then
    cp "$BOOTSTRAP_BUNDLE" "$TMPD/secrets.age"
  else
    fetch_bundle "$BOOT_URL/secrets.age" "$TMPD/secrets.age"
  fi
  [ -s "$TMPD/secrets.age" ] || die "empty bundle"
  decrypt_bundle "$TMPD"
  tar -tf "$TMPD/bundle.tar" >"$TMPD/names" || die "bundle is not a tar archive"
  tar -tvf "$TMPD/bundle.tar" | cut -c1 | grep -qE '[lh]' && die "refusing bundle with links"
  while IFS= read -r _n; do
    _n=${_n%/}
    bundle_path_ok "$_n" || die "refusing unexpected path in bundle: $_n"
  done <"$TMPD/names"
  # Never extract through a symlink: a pre-existing ~/.tokens, ~/.ssh, ~/.cloudflared or overlay dir link (or a
  # link at a member's own path) would redirect the writes, and the chmods below, to wherever it points.
  for _d in .tokens .ssh .cloudflared .config/dotfiles .config/dotfiles/private; do
    [ ! -L "$HOME/$_d" ] || die "refusing to restore: ~/$_d is a symlink (nothing was extracted)"
  done
  while IFS= read -r _m; do
    _m=${_m%/}
    [ ! -L "$HOME/$_m" ] || die "refusing to restore: ~/$_m is a symlink (nothing was extracted)"
  done <"$TMPD/names"

  tar -C "$HOME" -xf "$TMPD/bundle.tar" --no-same-owner --skip-old-files
  for _d in .tokens .ssh .cloudflared; do
    if [ -d "$HOME/$_d" ] && [ ! -L "$HOME/$_d" ]; then chmod 700 "$HOME/$_d"; find -P "$HOME/$_d" -type f -exec chmod 600 {} +; fi
  done
  if [ -d "$HOME/.ssh" ] && [ ! -L "$HOME/.ssh" ]; then find -P "$HOME/.ssh" -maxdepth 1 -type f -name '*.pub' -exec chmod 644 {} +; fi
  for _d in .env .pgpass .my.cnf; do
    if [ -f "$HOME/$_d" ] && [ ! -L "$HOME/$_d" ]; then chmod 600 "$HOME/$_d"; fi
  done
  # Private overlay: dirs 700, files lose every group/other bit (an executable in private/bin stays 700).
  _pv="$HOME/.config/dotfiles/private"
  if [ -d "$_pv" ] && [ ! -L "$_pv" ]; then find -P "$_pv" -type d -exec chmod 700 {} +; find -P "$_pv" -type f -exec chmod go= {} +; fi
  log "restored $(grep -vc '/$' "$TMPD/names") files (names not shown; values never printed)"
}

if skip import; then log "skip: import"; else
  log "==> restoring secrets (authenticator code, then passphrase)"
  import_secrets
fi

# ---- 3. GitHub auth + clone --------------------------------------------------
if skip gh; then log "skip: gh"; else
  if [ -r "$HOME/.tokens/.github" ] && command -v gh >/dev/null 2>&1; then
    log "==> gh auth (token from bundle)"
    gh auth login --with-token <"$HOME/.tokens/.github" || warn "gh auth login failed"
    gh auth setup-git || warn "gh auth setup-git failed"
  else
    warn "no ~/.tokens/.github or gh — clone of a private repo may fail"
  fi
fi

# Secrets were restored under umask 077. The checkout and the installer must run with a normal umask,
# otherwise bind-mounted dirs (devtools/mysql/init) are unreadable to the container's mysql user and
# the MySQL container crash-loops ("ls: cannot open directory '/docker-entrypoint-initdb.d/'").
umask 022

if skip clone; then log "skip: clone"; else
  if [ -d "$DOTFILES_DIR/.git" ]; then
    log "dotfiles present: $DOTFILES_DIR (pull --ff-only)"
    git -C "$DOTFILES_DIR" pull --ff-only || warn "git pull failed; continuing with local tree"
  else
    log "==> clone $DOTFILES_REPO -> $DOTFILES_DIR"
    git clone "$DOTFILES_REPO" "$DOTFILES_DIR" || die "clone failed"
  fi
fi

# ---- 4. install + test -------------------------------------------------------
if skip run; then log "skip: run"; else
  cd "$DOTFILES_DIR"
  # Stage 0 only runs on a new machine: restore the learnings/works backups from R2 (existing files are kept).
  # Opt out with BACKUP_ADOPT=0.
  BACKUP_ADOPT=${BACKUP_ADOPT:-1}
  export BACKUP_ADOPT
  FORCE=1 ./install/main.sh || warn "main.sh reported failures (see its summary/log)"
  ./install/test.sh || warn "test.sh reported failures"
fi

log "stage 0 done. Manual: gcloud auth login (once per account), bw login / op signin, re-login for docker group."

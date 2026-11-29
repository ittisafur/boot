# apps/installer

Stage-0 one-liner script served at `GET /bootstrap.sh` on the boot worker.

**Editing:** change [`~/dotfiles/install/bootstrap.sh`](../../../dotfiles/install/bootstrap.sh), commit dotfiles, then:

```sh
apps/installer/sync-from-dotfiles.sh   # refresh copy here
boot-publish                           # from dotfiles (DOTFILES_DIR or default ~/dotfiles)
```

`bootstrap.sh` in this directory is a **published mirror** for the monorepo layout; dotfiles remains the day-to-day edit path until the team moves authoring here.

`boot-publish` can target this file with:

```sh
BOOT_SCRIPT=~/Works/LevantarLabs/boot/apps/installer/bootstrap.sh boot-publish
```
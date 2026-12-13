# billspc

billspc is a self-hosted cloud filesystem for a Mac, with Google Drive as the storage and rclone as the engine.

It is the part of a Drive sync that has to be careful. rclone can empty a whole Drive with one wrong command, a consent page can give a token for the wrong account, and a desktop sync client keeps rules that nothing else reads. billspc is a Python package and a command line for those parts.

- **An allowlist before every rclone command.** Reads, a copy of a listed set of files, and the consent's own config steps are allowed. `sync`, `bisync`, `move`, `delete`, `purge` and every flag not chosen for a command are refused before anything runs. The tests try every flag rclone lists on every command.
- **Filter files.** A built-in list of what never syncs (`.git`, `node_modules`, half-written files, Finder's `.DS_Store`, link files to Google documents), ignore patterns and included folders, written as rclone filter lines for `copy` and `bisync`. The tests hold real rclone to the Python matcher, file for file.
- **A supervised Google consent.** `rclone config reconnect` runs under a supervisor that answers its questions, ends it after a lifetime, and checks whose account the new token belongs to. A token for another account is discarded at once.
- **Leaving Insync.** It reads Insync's databases read only, prints their schema without a row, and writes each account's ignore rules to a file. A value shaped like a token is never returned.
- **A scan of what changed.** Every file changed under a folder since a moment, including every file under a folder moved after it, written atomically.

It runs on macOS, and everything but the keychain store and APFS's date added runs on Linux too.

## Install

```bash
pip install billspc
brew install rclone        # 1.75.2 or newer
billspc rclone-version
```

## Use

Copy `examples/config.example.toml` to `~/.config/billspc/config.toml` and complete it with your remote and folder. You need an OAuth client from a Google Cloud project (type "Desktop app") with the Drive API on, saved as the JSON file Google gives you.

```bash
billspc consent gdrive                  # prints Google's page, waits, checks the account
billspc account gdrive                  # whose account the token belongs to
billspc filters drive --out ~/.config/billspc/drive.filters
billspc scan drive --since 2026-01-31T12:00:00+00:00
```

The page `billspc consent` prints is on `127.0.0.1:53682`, where rclone serves every consent. Open it in the browser on the same machine. The token goes into the encrypted rclone config and nowhere else, and the config's password goes into the macOS keychain (or a private file, with `password_store = "files"`).

To leave Insync, quit Insync first, then

```bash
billspc insync schema                   # tables and columns, never a row
billspc insync rules --out ~/.config/billspc/ignore.txt
billspc insync gone                     # synced files gone from this computer, which a restarted Insync may delete in the cloud
```

and set `ignore_file` for the folder.

### A read only share with a bounded cache

`billspc share` shows one folder of a remote to this machine as an NFS share, and keeps on disk what has been read, so reading it again downloads nothing. It is for a program that reads large files where they are, such as a media server.

```bash
mkdir -p ~/.cache/films
billspc share gdrive Films --cache ~/.cache/films --keep-free 10% --max-cache 20G --port 20490
```

- `--keep-free` is the share of the cache's disk that stays free. `--max-cache` is the cache's own limit, a size or a share of the same disk. Both are required and neither has a default.
- What was read stays until one of those two limits needs the room. rclone on its own drops a file an hour after its last use.
- The free space rule is a target. rclone looks at it once a minute and cannot drop a file that is open.
- The cache folder has to exist. A disk that is not plugged in stops the start instead of the cache landing somewhere else.
- NFS asks for no password, so the share listens on `127.0.0.1` only, refuses every write and never serves a whole remote. Anything running on the machine, containers included, can read the folder while it is up.

The command becomes rclone itself, so launchd or systemd can keep it running. `--print` shows the rclone command line and starts nothing. A container on the same machine can mount the share as an NFS volume, with NFS version 3, TCP and the port given for both `port` and `mountport`.

## Use it from Python

`examples/catch_up.py` copies every file changed under a folder since a moment, upload only. It lists the files with `billspc.scan`, plans the copy with a dry run, refuses the plan if it does anything but copy the listed files, and then copies.

```bash
python examples/catch_up.py ~/Drive gdrive: 2026-01-31T12:00:00+00:00 \
  --config ~/.config/billspc/rclone/gdrive.conf \
  --password-command "/usr/bin/security find-generic-password -a billspc -s billspc-gdrive -w"
```

The modules are `billspc.rclone`, `billspc.filters`, `billspc.consent`, `billspc.insync`, `billspc.scan` and `billspc.share`. Each docstring says what it guards against and why.

### The environment rclone runs with

Every program billspc starts gets an environment built from nothing, with only `HOME`, the user and locale variables and a short `PATH`. A variable you exported (an `RCLONE_*` override, a proxy) never reaches rclone.

To choose the environment yourself, pass `env=` (a dict) to any function that starts a program. That dict is the whole environment the program gets, in place of the one billspc builds. `env=None`, the default, keeps the built one.

- In `billspc.rclone` (`run`, `popen`, `installed_version` and `version_ok`) the `path` argument is not used when `env` is given. `RCLONE_CONFIG_PASS` is still added when you pass `config_password`. A dict that holds any `RCLONE_*` variable is refused before anything runs, because such a variable changes what rclone does outside the checked command line.
- `popen` takes `env` as its own argument, so it never reaches `subprocess.Popen` through the other keyword arguments, which go to Popen unchanged.
- In `billspc.consent` each function passes its `env` on to every program it starts (rclone, `ps` and `security`). `supervise` puts its no-open folder first on the `PATH` of the dict you give, so rclone still cannot open a browser. `spawn_command` does not use `keep` when `env` is given. A function you hand in (`spawn`, `owner_of`) gets no `env`, and `MacKeychain(env=...)` sets the environment of its own `security` calls.

```python
env = {"PATH": "/usr/bin:/bin", "HOME": "/path/to/home", "HTTPS_PROXY": "http://192.0.2.10:3128"}
rclone.run(["about", "gdrive:", "--json"], config=cfg, password_command=cmd, env=env)
```

## Claude Code

billspc ships a Claude Code skill with the rules above and the details behind them. `billspc skill` prints it, and `billspc skill --install` copies it to `~/.claude/skills/billspc`.

## Tests

```bash
pip install -e '.[test]'
pytest
```

They need no network and no Google account. The consent tests run real rclone against a stand-in Google on loopback. Tests that need rclone are skipped when it is not installed.

## Licence

MIT

Like Bill's PC, you can reach this box from any Pokémon Center.

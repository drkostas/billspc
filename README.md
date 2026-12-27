# billspc

billspc is a self-hosted cloud filesystem for a Mac, with Google Drive as the storage and rclone as the engine.

It is the part of a Drive sync that has to be careful. rclone can empty a whole Drive with one wrong command, a consent page can give a token for the wrong account, and a desktop sync client keeps rules that nothing else reads. billspc is a Python package and a command line for those parts.

- **An allowlist before every rclone command.** Reads, a copy of a listed set of files, and the consent's own config steps are allowed. `sync`, `move`, `purge` and every flag not chosen for a command are refused before anything runs. `delete` is allowed only for a written list of single files, with a limit no higher than the list is long, and into Drive's trash, where a file can be restored for 30 days. `bisync` is allowed in one shape only, the guarded two-way run below. The tests try every flag rclone lists on every command.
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

### Syncing a folder both ways

`billspc twoway` keeps one local folder and one folder of a remote the same, on rclone bisync. Each folder is its own bisync, with its own state, its own copy of the filters and its own folder of removed files, so a change to one folder never touches another. That matters because bisync stops whenever its filter list changes and asks for a `--resync`, and a resync only copies, so a file deleted on either side since the last run comes back.

bisync is refused when typed freely, because one wrong two-way command can empty a Drive: a sync against a side that is empty or not plugged in reads as everything deleted. The command billspc builds is the only shape the allowlist accepts, and each safeguard is a flag the allowlist insists on.

- A marker file (`.billspc-marker`) must be found on both sides (`--check-access`). A side that lost it stops the run.
- Deletes stop above a share of the files (`--max-delete`, at most 50, ten by default). In bisync this is a percentage, not a count.
- What a run removes from the local side is moved into a folder of its own (`--backup-dir1`) instead of being deleted. What it removes from the remote goes to the remote's trash (`--drive-use-trash=true`).
- Renames are followed (`--track-renames`), so a rename is one move and not a delete and an upload.
- A run that is interrupted recovers by itself (`--recover`, `--resilient`).
- Google documents and shortcuts are left alone.
- The filters are the same ones `billspc filters` writes: the built-in never-synced list, the folder's ignore file and its included folders.

A folder's first run is a plan. Nothing moves until a person has seen it.

```bash
billspc twoway plan docs                 # a dry run: files and bytes each way, deletes, the free disk
billspc twoway accept docs --plan-id <id>  # the first real run, for that plan only
billspc twoway run docs                  # an ordinary run (a dry run first, then the real one)
billspc twoway status docs
```

The plan says how many files and bytes would go up and come down, what would be deleted on each side, and whether what comes down fits the free disk with `keep_free` left over. A plan that does not fit is refused when accepted. A yes carries only to the plan it was given for, and only for a day. The marker is placed once, when the folder is first planned, and the local folder is never created, so a disk that is not plugged in stops that first run. A marker that is missing later stops the run and is not put back.

A run that is cut off leaves rclone's own lock file, which blocks every later run of the same two folders. billspc removes a lock whose process is gone (and keeps one held by a live rclone, so a slow run is never run beside), and every run also carries `--max-lock=2m` as rclone's own expiry. Expiry alone is not enough: measured on rclone 1.75.2, a run killed just after its lock appeared left nothing to recover from, and once the lock expired the next run marked the pair as errored and asked for a `--resync`.

A change to a folder's filters is never silent. `run` refuses with `filters_changed` and lists the lines added and removed. The way forward is `billspc twoway plan docs --resync`, whose numbers include what would come back, and the same explicit accept. The plan counts a renamed file as a copy and a delete, because rclone finds renames while it transfers.

To keep a folder on the remote alone, leave it out of the filters, accept the resync plan, and look that neither list of the last run still names it. Only then remove it here. The lists are `twoway/<folder>/work/*.path1.lst` and `*.path2.lst` in the state folder. While one of them names a file of that folder, the next run reads the removal as a delete and passes it on to the remote, and `--max-delete` stops that only when the folder is a large share of the files.

```toml
[folders.docs]
path = "~/Documents"
remote = "gdrive"
remote_path = "Documents"   # a folder of the remote, never its root
max_delete = 10             # a share of the files, at most 50
keep_free = "10%"           # a share of the disk that stays free
```

`billspc twoway list` gives the status of every folder that has a `remote_path`, each with its local path and remote folder, so a caller can find the root that holds a folder, a root inside it, or the folder as a root.

A caller that has to read `ready`, change the folder on this side and read again, with no run in between, holds the folder: `with twoway.hold(setup, "who") as h:`, and passes `hold=h` to `plan`, `baseline` and `run`. Every other caller is refused (`run` answers `refused` with the word `held`) and `status` says who holds it and since when. The hold is a lock of the holding process, so it ends with that process, and it never changes what a run would do.

The same functions are in `billspc.twoway` (`listing`, `status`, `plan`, `baseline`, `run`, `hold`), and each answers with plain dictionaries.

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

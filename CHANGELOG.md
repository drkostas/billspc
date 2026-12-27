# Changelog

## Unreleased

- The allowlist lets `rclone delete` run for a written list of files. The list must lie in `REPORT_DIR` and name single files, `--max-delete` can be no higher than the list is long, and the files go to Drive's trash. Without all three the command is refused, because `delete` without a list empties the whole path

- The README says how to keep a folder on the remote alone, and to read the lists of the last run before it is removed here
- An ignore pattern with a leading `/` means the top of the synced folder, as in a `.gitignore`. Before this it matched nothing, in billspc and in rclone, so a folder left out that way was still synced, and when it was then removed on one side the next two-way run deleted it on the other (up to the limit on deletes). A pattern of slashes alone is refused

- `billspc twoway` and `billspc.twoway` sync one folder both ways on rclone bisync, behind a plan that nothing moves for. `status`, `plan`, `accept` (the first real run, or a resync after a filter change) and `run`. Every folder is its own bisync with its own state, filters copy and removed-files folder. The allowlist accepts `bisync` in one shape only (`rclone.check_bisync`): a marker file on both sides, `--max-delete` between 1 and 50 percent, `--backup-dir1` for what leaves the local side, Drive's trash on, renames tracked, interruption recovery on, Google documents and shortcuts skipped, and the state, filters and removed files inside one folder (`rclone.TWOWAY_DIR`). `--force`, a free `--resync` and every other flag stay refused. A change to a folder's filters is refused until a resync plan is accepted. The folder section of the config takes `remote_path`, `max_delete` and `keep_free`. `billspc twoway list` and `twoway.listing` give every folder's status with its paths. `twoway.hold(setup, who)` holds one folder across several steps: every other caller is refused while it is held, `status` names the holder, and the hold ends with its process. Every bisync line carries `--max-lock=2m` (2m to 24h is all the allowlist takes), and a run first removes the lock files of rclone processes that are gone (`twoway.clear_dead_locks`), reporting them as `lock_cleared`; a lock held by a live rclone blocks the run

- `billspc share <remote> <folder>` shows one folder of a remote to this machine as a read only NFS share with a bounded cache. The cache keeps a share of its disk free, has a size limit of its own and holds what was read until one of the two needs the room. A missing limit or cache folder stops the start. The command line is written by billspc from checked values, and the allowlist for typed rclone lines still refuses `serve` and `mount`
- `scan.observe` and `scan.counted_from_sight` count the age of an unsynced change from when a file was first seen without a checked copy, not from the time it carries. A file moved in or copied with its times kept no longer reads as old the moment it appears. The record of first sights is a plain dict the caller keeps between listings

## 0.2.0

- A file copied with its original time kept (`cp -p`, `rsync -t`, an unpacked archive) is counted from when it was put at its path, its date added, not from the old time it carries. Before this, a backup made today of a file changed three days ago read as three days without a copy
- Every function that starts a program takes `env`, the whole environment that program gets. In `billspc.rclone` these are `run`, `popen`, `installed_version` and `version_ok`. In `billspc.consent` they are `MacKeychain` (its constructor, `has` and `add`), `proc_id`, `ours`, `spawn_command`, `rc` and every function that reaches them. `env=None` keeps the environment billspc builds, so existing callers see no change
- An `env` handed to rclone replaces the environment billspc builds. `RCLONE_CONFIG_PASS` is still added for `config_password`, and a dict with any `RCLONE_*` variable is refused before anything runs
- `popen` takes `env` as its own argument, so it never clashes with the keyword arguments it passes to Popen

## 0.1.0

First release.

- `billspc.rclone` runs rclone behind an allowlist of commands and of each command's flags, with an encrypted config opened by a password command or a password handed in through the environment. It reads dry-run plans, the files a copy wrote and a check's per-file verdicts
- `billspc.filters` holds the never-synced list, ignore patterns and included folders, as a Python matcher and as rclone filter lines
- `billspc.consent` runs Google's consent for an rclone remote under a supervisor, checks whose account the token belongs to and discards any other account's
- `billspc.insync` reads an Insync setup read only, its schema and its ignore rules, and never returns a secret-shaped value
- `billspc.scan` lists the files changed under a folder since a moment
- The `billspc` command and a Claude Code skill (`billspc skill`)

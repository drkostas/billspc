"""A guarded two-way sync of one folder at a time, on rclone bisync.

Why one folder at a time. bisync stops and asks for a `--resync` whenever its filter list changes,
and a resync only copies, so a file deleted on either side since the last run comes back. If every
folder shared one bisync, changing one folder's ignore rules would force that on all of them. So each
folder is its own bisync, with its own state, its own filters copy and its own removed-files folder,
all under `<state_dir>/twoway/<folder>/`. A change to one folder never touches another.

Why this module can exist beside the allowlist in `billspc.rclone`. That allowlist leaves out a free
`bisync` because one wrong two-way command can empty a Drive (a sync against an empty or unplugged
side reads as everything deleted). This module builds the one command line `rclone.check_bisync`
accepts, and the allowlist still refuses every other. Each safeguard is a flag the allowlist insists on:

- a marker file must be found on both sides (`--check-access`), so an empty or missing side stops the run
- deletes stop above a share of the files (`--max-delete`, a percentage in bisync)
- what the run removes from the local side is kept in a folder of its own (`--backup-dir1`)
- what it removes from Drive goes to Drive's trash (`--drive-use-trash=true`)
- renames are followed (`--track-renames`), so a rename is a move and not a delete and an upload
- an interrupted run recovers by itself (`--recover`, `--resilient`), and rclone's own lock file of a
  cut-off run expires after two minutes (`--max-lock`), or it would block every later run

On top of that, this module adds what rclone does not do:

- A folder's first run is a dry run. It says how many files and bytes would move each way and
  refuses when what would come down does not fit the free disk. The real run takes the plan's id
  (`accept`) and refuses when the plan is gone, old, changed or no longer fits.
- A change to a folder's filters is never silent. `run` refuses with `filters_changed` and names
  the lines added and removed. The way forward is a new plan of kind `resync`, and its numbers show
  what would come back, then the same explicit `accept`.
- The marker is placed once, when a folder is planned for the first time. After that a missing marker
  on either side stops the run, because a marker that comes back by itself would defeat it.

Everything here reads and writes only through `billspc.rclone`, which checks each command line.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from billspc import filters as filters_mod
from billspc import rclone
from billspc.rclone import Refused

#: how long a plan may wait for its yes before the real run asks for a new one
PLAN_MAX_AGE_S = 24 * 3600
#: how many paths of each kind a plan keeps to show a person
SAMPLE = 25
#: the default share of the disk that stays free, and of the files a run may delete
#: how long rclone's own lock file of a cut-off run lasts. It renews the lock a minute short of this
#: while it runs, so a lock that has expired was left by a run that stopped
MAX_LOCK = "2m"
KEEP_FREE = "10%"
MAX_DELETE = 10
ANSI = re.compile(r"\x1b\[[0-9;]*m")
QUEUE_COPY = re.compile(r"^- (Path[12])\s+Queue copy to (Path[12])\s+- (.+)$")
QUEUE_DELETE = re.compile(r"^- (Path[12])\s+Queue delete\s+- (.+)$")
#: a resync queues nothing. It says which side it is copying to, and the copies that follow go there
RESYNC_PHASE = re.compile(r"^- (Path[12])\s+Resync is copying files to\s+- (Path[12])$")


@dataclass
class Folder:
    """One folder that syncs both ways: its local path, its folder on the remote, its filters."""
    key: str
    local: Path
    remote: str  # a named remote and a folder of it, such as "gd:Projects" (never the root)
    filters: filters_mod.FilterSet
    max_delete: int = MAX_DELETE
    keep_free: str = KEEP_FREE


@dataclass
class Setup:
    """What one two-way folder needs to run rclone: the folder, the state folder and the config."""
    folder: Folder
    state_dir: Path  # the state folder of billspc; this module keeps its files under twoway/<key>
    config: Path | None = None
    password_command: str | None = None
    config_password: str | None = None
    env: dict | None = None
    timeout: float = 6 * 3600

    @property
    def base(self) -> Path:
        return Path(self.state_dir) / "twoway" / self.folder.key

    def path(self, name: str) -> Path:
        return self.base / name


# ------------------------------------------------------------------------------------ small helpers

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _strip(text: str) -> str:
    return ANSI.sub("", text or "")


def _read_state(s: Setup) -> dict:
    try:
        return json.loads(s.path("state.json").read_text())
    except (OSError, ValueError):
        return {}


def _write_state(s: Setup, state: dict) -> None:
    s.base.mkdir(parents=True, exist_ok=True)
    tmp = s.path("state.json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(state, out, indent=1, sort_keys=True, default=str)
    os.replace(tmp, s.path("state.json"))


def _held(s: Setup) -> dict | None:
    """Who holds the folder, from the hold's own lock: {held_by, since}, or None. The lock belongs to
    the holding process, so a holder that died holds nothing."""
    if not s.path("hold.lock").exists():
        return None
    with open(s.path("hold.lock"), "a+") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            try:
                return json.loads(s.path("hold.json").read_text())
            except (OSError, ValueError):
                return {"held_by": "unknown", "since": None}
        fcntl.flock(fh, fcntl.LOCK_UN)
    return None


class Hold:
    """A folder held by a caller. Pass it as `hold=` to `plan`, `baseline` and `run` to act on the
    folder while holding it. Any other caller is refused until it is let go."""

    def __init__(self, s: Setup, who: str):
        self.setup, self.who, self._fh = s, who, None

    def __enter__(self) -> "Hold":
        s = self.setup
        s.base.mkdir(parents=True, exist_ok=True)
        self._fh = open(s.path("hold.lock"), "a+")
        try:
            fcntl.flock(self._fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._fh.close()
            self._fh = None
            h = _held(s) or {}
            raise Refused(f"{s.folder.key} is already held by {h.get('held_by', 'another caller')} "
                          f"since {h.get('since')}") from None
        # a run or plan already under way is not stopped by a hold, so a hold is given only when none is.
        # Taking and letting go of the run lock proves it, and anything that starts later sees the hold
        try:
            with _locked(s):
                s.path("hold.json").write_text(json.dumps({"held_by": self.who, "since": _now().isoformat()}))
        except Refused:
            fcntl.flock(self._fh, fcntl.LOCK_UN)
            self._fh.close()
            self._fh = None
            raise Refused(f"{s.folder.key} is being planned or run, so it cannot be held now") from None
        return self

    def __exit__(self, *exc) -> None:
        try:
            self.setup.path("hold.json").unlink()
        except OSError:
            pass
        fcntl.flock(self._fh, fcntl.LOCK_UN)
        self._fh.close()
        self._fh = None


def hold(s: Setup, who: str) -> Hold:
    """Hold one folder, as a context manager. While it is held, `run`, `plan` and `baseline` refuse
    for every caller that does not pass the hold, and `status` says who holds it and since when. The
    hold is a lock of the holding process, so it ends with that process, and it is not a state of the
    folder: holding one never changes what a run would do. The reason for it: a caller that must read
    `ready`, change the folder on this side and read again, without a run between, holds it across
    those steps."""
    return Hold(s, who)


def _not_held_by_another(s: Setup, h: Hold | None) -> None:
    held = _held(s)
    if held is not None and not (h is not None and h.setup.base == s.base and h._fh is not None):
        raise Refused(f"{s.folder.key} is held by {held.get('held_by')} since {held.get('since')}, "
                      "so nothing runs or is planned for it until it is let go")


@contextmanager
def _locked(s: Setup):
    """One run at a time per folder. A second caller is refused at once rather than queued."""
    s.base.mkdir(parents=True, exist_ok=True)
    with open(s.path("lock"), "a+") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Refused(f"{s.folder.key} is already being planned or run") from None
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


#: the longest file name the disk takes, less the longest ending bisync adds to its listing names
NAME_ROOM = 255 - len(".path1.lst-dry-old")


def state_name_length(folder: Folder) -> int:
    """How long bisync's listing file name for this pair is. It is both folders' full paths, each with
    its slashes and colons turned to underscores, joined by two dots."""
    one = lambda t: re.sub(r"[/\\:]", "_", str(t)).lstrip("_")  # noqa: E731
    return len(f"{one(folder.local)}..{one(folder.remote)}")


def filter_lines(folder: Folder) -> list[str]:
    return folder.filters.lines()


def filters_md5(lines: list[str]) -> str:
    """The MD5 of the lines as `write_filter_file` writes them, with no header."""
    return hashlib.md5("".join(f"{l}\n" for l in lines).encode("utf-8")).hexdigest()


def keep_free_bytes(folder: Folder) -> int:
    from billspc import share
    return share.keep_free_bytes(folder.keep_free, shutil.disk_usage(folder.local).total)


def free_bytes(folder: Folder) -> int:
    return shutil.disk_usage(folder.local).free


# ------------------------------------------------------------------------------------ the command line

def _args(s: Setup, *, filters_file: Path, backup: Path | None = None, resync: bool = False,
          dry: bool = False) -> list[str]:
    f = s.folder
    run_id = _now().strftime("%Y%m%dT%H%M%SZ")
    out = ["bisync", str(f.local), f.remote,
           "--check-access", f"--check-filename={rclone.MARKER}", "--recover", "--resilient",
           "--track-renames", "--drive-use-trash=true", "--drive-skip-gdocs", "--drive-skip-shortcuts",
           f"--max-delete={f.max_delete}", f"--max-lock={MAX_LOCK}", f"--filters-file={filters_file}",
           f"--workdir={s.path('work')}",
           f"--backup-dir1={backup or s.path('removed') / run_id}",
           "--use-json-log", "-v"]
    if resync:
        out += ["--resync", "--resync-mode=newer"]
    if dry:
        out.append("--dry-run")
    return out


def _run(s: Setup, args: list[str]):
    return rclone.run(args, config=s.config, password_command=s.password_command,
                      config_password=s.config_password, env=s.env, timeout=s.timeout)


# ------------------------------------------------------------------------------------ reading output

def _relative(target: str, root: str, known: set[str]) -> str:
    """A path rclone printed, relative to the folder it lies in.

    rclone prints a local path in full. For the remote's side it prints whatever the backend calls the
    path, which this module cannot test against a real Drive, so the reading has three steps. First the
    folder's own text is cut from the front. Then, failing that, the longest file name rclone reported
    elsewhere in the same log (the `object` of its copy lines) that the path ends with. Last, the whole
    printed path, so a file is still counted and listed when nothing else matched."""
    for r in {root, root.rstrip("/")}:
        if target.startswith(r + "/"):
            return target[len(r) + 1:]
    if ":" in root and ":" in target:
        name, _, sub = root.partition(":")
        t_name, _, t_sub = target.partition(":")
        sub = sub.strip("/")
        if t_name == name and t_sub.strip("/").startswith(sub + "/"):
            return t_sub.strip("/")[len(sub) + 1:]
    ends = [k for k in known if target == k or target.endswith("/" + k)]
    return max(ends, key=len) if ends else target


def read_moves(lines: list[dict], local: str, remote: str) -> dict:
    """What a bisync run queued or did, from its own json log: the files to copy up (to the remote) and
    down (to the local folder), and the files to delete on each side, each with its size when rclone said it.

    Path1 is the local folder and Path2 the remote one. A copy line names the side it goes TO, and a
    delete line the side it happens on. The sizes come from the lines that follow (`Skipped copy` in a
    dry run, `Copied` in a real one), matched by the path inside the folder."""
    known = {o["object"] for o in lines if isinstance(o.get("object"), str) and not o.get("object", "").startswith("Local file system")}
    up: dict[str, int | None] = {}
    down: dict[str, int | None] = {}
    del_local: dict[str, int | None] = {}
    del_remote: dict[str, int | None] = {}
    copy_size: dict[str, int] = {}
    gone_size: dict[str, int] = {}
    phase = None  # the side a resync is copying to, once it has said so
    resync_seen: dict[str, dict[str, int | None]] = {"Path1": {}, "Path2": {}}
    for o in lines:
        msg = _strip(o.get("msg") if isinstance(o.get("msg"), str) else "")
        m = RESYNC_PHASE.match(msg)
        if m:
            phase = m.group(2)
            continue
        m = QUEUE_COPY.match(msg)
        if m:
            side = m.group(2)
            rel = _relative(m.group(3), local if side == "Path1" else remote, known)
            (down if side == "Path1" else up)[rel] = None
            continue
        m = QUEUE_DELETE.match(msg)
        if m:
            side = m.group(1)
            rel = _relative(m.group(2), local if side == "Path1" else remote, known)
            (del_local if side == "Path1" else del_remote)[rel] = None
            continue
        size, obj = o.get("size"), o.get("object")
        if isinstance(obj, str) and isinstance(size, int) and not isinstance(size, bool):
            step = o.get("skipped") or ""
            if step == "copy" or rclone.COPIED.match(msg):
                copy_size[obj] = size
                if phase is not None:
                    resync_seen[phase][obj] = size
            elif step in ("delete", "move into backup dir") or msg.startswith("Deleted"):
                gone_size[obj] = size
    for side, table in (("Path1", down), ("Path2", up)):
        table.update(resync_seen[side])
    for table, sizes in ((up, copy_size), (down, copy_size), (del_local, gone_size), (del_remote, gone_size)):
        for rel in table:
            table[rel] = sizes.get(rel)
    return {"up": up, "down": down, "delete_local": del_local, "delete_remote": del_remote}


def _count(table: dict) -> dict:
    return {"files": len(table), "bytes": sum(v or 0 for v in table.values()),
            "unsized": sum(1 for v in table.values() if v is None), "sample": sorted(table)[:SAMPLE]}


def summary(moves: dict) -> dict:
    return {k: _count(v) for k, v in moves.items()}


#: what rclone says when it stops, and the plain word for it
WHY = (("too many deletes", "max_delete"), ("check file check failed", "marker_missing"),
       ("filters file has changed", "filters_changed"), ("must run --resync", "needs_resync"),
       ("cannot find prior path1 or path2 listings", "needs_resync"),
       ("prior lock file found", "locked"), ("not found", "not_found"))


def why(text: str, rc: int) -> str:
    low = _strip(text).lower()
    for needle, word in WHY:
        if needle in low:
            return word
    return "failed" if rc else "ok"


def _error_tail(text: str) -> str:
    lines = [_strip(l) for l in (text or "").splitlines() if "ERROR" in l or "Failed" in l or "NOTICE" in l]
    return " | ".join(lines[-4:])[:600]


# ------------------------------------------------------------------------------------ rclone's own lock

#: a lock file with nothing readable in it is left alone for this long, in case rclone is writing it
EMPTY_LOCK_GRACE_S = 120


def _runs_this_pair(pid: int, workdir: Path) -> bool:
    """Whether a live process is an rclone whose command line names this folder's work folder.

    A process ids are reused, and after a restart they start again from low numbers, so a lock whose
    process id now belongs to another rclone (a catch-up upload, a consent check, another folder's
    run) was left by a run that is gone. Every bisync line billspc builds carries --workdir=<folder>,
    so the command line says which pair a process works for."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # alive and not ours to read, so it is not taken for dead
    import subprocess
    out = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "command="], capture_output=True, text=True,
                         timeout=10)
    line = out.stdout.strip()
    # ps joins the arguments with spaces, so the folder is matched as text between the spaces that
    # surround it. Splitting the line would cut a folder whose path holds a space (such as
    # "Application Support") into pieces that never match, and a live run's lock would read as dead
    return "rclone" in os.path.basename(line.split(" ", 1)[0]) and f" --workdir={workdir} " in f" {line} "


def clear_dead_locks(s: Setup) -> list[str]:
    """Remove rclone's own lock files in this folder's work folder that no running rclone holds, and
    return their names. Called under billspc's own lock, so no billspc run is active.

    bisync keeps a lock file while it runs and a cut-off run leaves it. Left alone it blocks every later
    run of the pair, and --max-lock only makes it expire, after which rclone, finding no files from the
    interrupted run to recover from, marks the pair as errored and asks for a --resync (measured on
    rclone 1.75.2 by killing a run as soon as its lock appeared). The lock names the process that
    wrote it, so a lock whose process is gone is removed here, which is what deleting it by hand does,
    and one whose process is a live rclone working in this folder's work folder is kept, so a run that
    is only slow is never run beside. Any other process holding the id is not this pair's run."""
    cleared = []
    for lck in sorted(s.path("work").glob("*.lck")):
        try:
            data = json.loads(lck.read_text())
        except (OSError, ValueError):
            data = None
        pid = data.get("PID") if isinstance(data, dict) else None
        if isinstance(pid, (str, int)) and str(pid).isdigit() and int(pid) > 0:
            if _runs_this_pair(int(pid), s.path("work")):
                continue
        elif time.time() - lck.stat().st_mtime < EMPTY_LOCK_GRACE_S:
            continue
        lck.unlink(missing_ok=True)
        cleared.append(lck.name)
    return cleared


# ------------------------------------------------------------------------------------ the marker

def _marker_list(s: Setup) -> Path:
    p = s.path("marker.list")
    p.write_text(rclone.MARKER + "\n")
    return p


def _remote_has_marker(s: Setup) -> bool | None:
    """Whether the marker is on the remote folder: True, False, or None when rclone could not say."""
    r = rclone.run(["lsjson", f"{s.folder.remote}/{rclone.MARKER}", "--stat"], config=s.config,
                   password_command=s.password_command, config_password=s.config_password, env=s.env,
                   timeout=120)
    if r.returncode == 0:
        return True
    if "not found" in _strip(r.stderr).lower():
        return False
    return None


def place_marker(s: Setup) -> dict:
    """Put the marker on both sides for a folder that has never been planned. The local folder has to
    exist (it is never created here, so an unplugged disk stops the first run), and a marker that is
    already on a side is never written over."""
    f = s.folder
    if _read_state(s).get("baseline") is not None:
        raise Refused(f"{f.key} has a baseline, so its marker is never placed again: a side that lost "
                      "its marker may be empty, and a marker put back would hide that")
    if not f.local.is_dir():
        raise Refused(f"{f.local} is not a folder here: it is not created, so a disk that is not "
                      "plugged in stops the first run")
    placed = []
    mark = f.local / rclone.MARKER
    if not mark.exists():
        mark.write_text("")
        placed.append("local")
    on_remote = _remote_has_marker(s)
    if on_remote is None:
        raise Refused(f"could not read {f.remote} to look for the marker, so nothing was placed there")
    if not on_remote:
        got = rclone.run(["copy", str(f.local), f.remote, f"--files-from-raw={_marker_list(s)}",
                          "--ignore-existing", "--no-traverse", "--drive-use-trash=true"], config=s.config,
                         password_command=s.password_command, config_password=s.config_password, env=s.env,
                         timeout=300)
        if got.returncode != 0:
            raise Refused(f"the marker did not reach {f.remote}: {_error_tail(got.stderr)}")
        placed.append("remote")
    return {"placed": placed}


# ------------------------------------------------------------------------------------ plans

def _filter_change(old: list[str], new: list[str]) -> dict:
    return {"added": [l for l in new if l not in old], "removed": [l for l in old if l not in new]}


def listing(setups: dict) -> list[dict]:
    """The status of every setup, sorted by folder, each with its local path and remote folder. A caller
    that must find the two-way root holding a folder, a root inside it, or the folder as a root reads
    this and compares the paths."""
    return [status(setups[k]) for k in sorted(setups)]


def status(s: Setup) -> dict:
    """Where one folder stands, without running rclone.

    state: `new` (never planned), `planned` (a plan waits for its yes, no baseline yet), `ready`
    (a baseline exists and the filters are the ones it was made with), `filters_changed` (the config's
    filters differ from the baseline's, so a resync plan is the way forward), `interrupted` (a run began
    and did not record its end)."""
    st = _read_state(s)
    cur = filters_md5(filter_lines(s.folder))
    base = st.get("baseline")
    if base is None:
        kind = "planned" if st.get("plan") else "new"
    elif st.get("running"):
        kind = "interrupted"
    elif base["filters_md5"] != cur:
        kind = "filters_changed"
    else:
        kind = "ready"
    out = {"folder": s.folder.key, "state": kind, "held": _held(s), "local": str(s.folder.local), "remote": s.folder.remote,
           "filters_md5": cur, "baseline": base, "last_run": st.get("last_run"),
           "plan": ({k: v for k, v in st["plan"].items() if k != "filters_lines"} if st.get("plan") else None)}
    if kind == "filters_changed":
        out["filters_change"] = _filter_change(base.get("filters_lines") or [], filter_lines(s.folder))
    return out


def plan(s: Setup, *, resync: bool = False, hold: Hold | None = None) -> dict:
    """Run a dry run for the folder and keep what it says. Nothing moves.

    A folder with no baseline gets a `baseline` plan, and so does one asked for with `resync=True`
    (which is how a changed filter list is taken in, as a plan of kind `resync`). Any other gets a plan
    of kind `run`. The result holds the plan's id, how many files and bytes would move each way, what
    would be deleted on each side, the free disk against what would come down, and `fits`."""
    f = s.folder
    if state_name_length(f) > NAME_ROOM:
        raise Refused(f"{f.key}: the two folders' paths are too long for bisync's state files "
                      f"({state_name_length(f)} of {NAME_ROOM} characters). Sync a folder with a shorter path")
    with _locked(s):
        _not_held_by_another(s, hold)
        st = _read_state(s)
        base = st.get("baseline")
        kind = "baseline" if base is None else ("resync" if resync else "run")
        if kind == "run" and base["filters_md5"] != filters_md5(filter_lines(f)):
            raise Refused(f"{f.key}: the filter list changed since the baseline, so a plan of kind resync "
                          "is the way forward (see status for the lines)")
        marker = {"placed": []}
        if base is None:
            marker = place_marker(s)
        else:
            if not (f.local / rclone.MARKER).exists():
                raise Refused(f"{f.key}: the marker file is missing in {f.local}, so nothing runs. A side that "
                              "lost its marker may be empty or the wrong disk")
        lines = filter_lines(f)
        s.base.mkdir(parents=True, exist_ok=True)
        ffile = s.path("filters.txt") if kind == "run" else s.path("filters.plan.txt")
        filters_mod.write_filter_file(ffile, lines)
        clear_dead_locks(s)
        r = _run(s, _args(s, filters_file=ffile, resync=kind != "run", dry=True))
        log = rclone.json_log(r.stdout + "\n" + r.stderr)
        if r.returncode != 0:
            raise Refused(f"the dry run of {f.key} stopped ({why(r.stderr, r.returncode)}): {_error_tail(r.stderr)}")
        moves = read_moves(log, str(f.local), f.remote)
        nums = summary(moves)
        free, keep = free_bytes(f), keep_free_bytes(f)
        down = nums["down"]["bytes"]
        fits = down + keep <= free
        pid = hashlib.sha256(json.dumps([kind, filters_md5(lines), sorted(moves["up"]), sorted(moves["down"]),
                                         sorted(moves["delete_local"]), sorted(moves["delete_remote"])]).encode()
                             ).hexdigest()[:16]
        out = {"plan_id": pid, "kind": kind, "folder": f.key, "local": str(f.local), "remote": f.remote,
               "created_at": _now().isoformat(), "filters_md5": filters_md5(lines), "filters_lines": lines,
               **nums, "free_bytes": free, "keep_free_bytes": keep, "fits": fits,
               "marker_placed": marker["placed"]}
        if kind == "resync":
            out["filters_change"] = _filter_change(base.get("filters_lines") or [], lines)
            out["warning"] = ("a resync only copies, so a file deleted on either side since the last run "
                              "comes back; the files listed to copy include those")
        st["plan"] = out
        _write_state(s, st)
        return {k: v for k, v in out.items() if k != "filters_lines"}


def _taken_plan(s: Setup, st: dict, accept: str, kinds: tuple[str, ...]) -> dict:
    p = st.get("plan")
    if not p or p.get("kind") not in kinds:
        raise Refused(f"{s.folder.key} has no {'/'.join(kinds)} plan waiting: ask for one first")
    if p["plan_id"] != accept:
        raise Refused(f"{s.folder.key}: the plan waiting is {p['plan_id']}, not {accept!r}. A person said yes "
                      "to a plan, and the yes carries only to that one")
    age = (_now() - datetime.fromisoformat(p["created_at"])).total_seconds()
    if age > PLAN_MAX_AGE_S:
        raise Refused(f"{s.folder.key}: plan {accept} is {age / 3600:.0f} h old, so a new one is needed")
    if p["filters_md5"] != filters_md5(filter_lines(s.folder)):
        raise Refused(f"{s.folder.key}: the filter list changed since plan {accept}, so a new one is needed")
    if p["down"]["bytes"] + keep_free_bytes(s.folder) > free_bytes(s.folder):
        raise Refused(f"{s.folder.key}: what would come down ({p['down']['bytes']} bytes) no longer fits the "
                      f"free disk with {s.folder.keep_free} kept free")
    return p


def baseline(s: Setup, accept: str, *, hold: Hold | None = None) -> dict:
    """Make the folder's first state (kind `baseline`) or take a changed filter list in (kind `resync`),
    for the plan a person said yes to. This is the one place a `--resync` runs. It copies both ways and
    deletes nothing: where a file differs the newer one wins. An older local copy goes to the folder
    of removed files, and an older remote copy is overwritten and kept only as the remote's earlier version."""
    f = s.folder
    with _locked(s):
        _not_held_by_another(s, hold)
        st = _read_state(s)
        p = _taken_plan(s, st, accept, ("baseline", "resync"))
        lines = p["filters_lines"]
        ffile = s.path("filters.txt")
        filters_mod.write_filter_file(ffile, lines)
        clear_dead_locks(s)
        st["running"] = {"since": _now().isoformat(), "plan_id": accept}
        _write_state(s, st)
        r = _run(s, _args(s, filters_file=ffile, resync=True))
        log = rclone.json_log(r.stdout + "\n" + r.stderr)
        word = why(r.stderr, r.returncode)
        st = _read_state(s)
        st.pop("running", None)
        done = {"at": _now().isoformat(), "plan_id": accept, "rc": r.returncode, "why": word,
                **summary(read_moves(log, str(f.local), f.remote))}
        if r.returncode == 0:
            st["baseline"] = {"at": done["at"], "filters_md5": p["filters_md5"], "filters_lines": lines,
                              "plan_id": accept, "kind": p["kind"]}
            st.pop("plan", None)
        st["last_run"] = done
        _write_state(s, st)
        return {"outcome": "done" if r.returncode == 0 else "failed", "why": word,
                "detail": _error_tail(r.stderr), **{k: v for k, v in done.items() if k not in ("why",)}}


def run(s: Setup, *, dry_first: bool = True, hold: Hold | None = None) -> dict:
    """One ordinary two-way run for a folder with a baseline.

    It is refused (never run) when there is no baseline, when the filter list differs from the
    baseline's (`filters_changed`), or when the marker is missing locally. With `dry_first` (the
    default) a dry run comes first, and the real run is refused when what would come down does not
    fit the free disk. rclone itself stops above --max-delete and when a marker is missing on the
    remote, and the answer says which."""
    f = s.folder
    with _locked(s):
        # the hold is tested under the run lock, so a caller that waited for the lock still sees a hold
        # taken while it waited
        try:
            _not_held_by_another(s, hold)
        except Refused as e:
            return {"outcome": "refused", "why": "held", "detail": str(e)}
        st = _read_state(s)
        base = st.get("baseline")
        refuse = lambda word, text: {"outcome": "refused", "why": word, "detail": text}  # noqa: E731
        if base is None:
            return refuse("no_baseline", f"{f.key} has no baseline: plan and accept one first")
        # a "running" entry found under the folder's lock can only be a run that was cut off, because
        # the lock goes with its process. rclone's --recover (always on) takes up where it stopped, so
        # this run goes ahead and says which one it recovered. status reads interrupted until it ends
        recovered = (st.get("running") or {}).get("since")
        lines = filter_lines(f)
        if base["filters_md5"] != filters_md5(lines):
            return {**refuse("filters_changed", f"{f.key}: the filter list changed since the baseline; a "
                             "resync plan is the way forward"),
                    "filters_change": _filter_change(base.get("filters_lines") or [], lines)}
        if not f.local.is_dir() or not (f.local / rclone.MARKER).exists():
            return refuse("marker_missing", f"the marker file is missing in {f.local}: the folder may be "
                                            "empty or the wrong disk, so nothing runs")
        ffile = s.path("filters.txt")
        filters_mod.write_filter_file(ffile, base.get("filters_lines") or lines)
        lock_cleared = clear_dead_locks(s)
        if dry_first:
            d = _run(s, _args(s, filters_file=ffile, dry=True))
            if d.returncode != 0:
                return refuse(why(d.stderr, d.returncode), _error_tail(d.stderr))
            nums = summary(read_moves(rclone.json_log(d.stdout + "\n" + d.stderr), str(f.local), f.remote))
            if nums["down"]["bytes"] + keep_free_bytes(f) > free_bytes(f):
                return refuse("does_not_fit", f"what would come down ({nums['down']['bytes']} bytes) does not "
                                              f"fit the free disk with {f.keep_free} kept free")
        st["running"] = {"since": _now().isoformat()}
        _write_state(s, st)
        r = _run(s, _args(s, filters_file=ffile))
        log = rclone.json_log(r.stdout + "\n" + r.stderr)
        word = why(r.stderr, r.returncode)
        st = _read_state(s)
        st.pop("running", None)
        done = {"at": _now().isoformat(), "rc": r.returncode, "why": word,
                **summary(read_moves(log, str(f.local), f.remote))}
        if recovered:
            done["recovered"] = recovered
        if lock_cleared:
            done["lock_cleared"] = lock_cleared
        st["last_run"] = done
        _write_state(s, st)
        return {"outcome": "done" if r.returncode == 0 else "failed", "why": word,
                "detail": _error_tail(r.stderr), **{k: v for k, v in done.items() if k not in ("why",)}}

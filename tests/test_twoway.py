"""The guarded two-way sync, run by real rclone against a local stand-in remote.

Each test makes a folder on this machine and a second folder that plays Drive (an rclone alias remote in
an encrypted config), then asks for plans and runs through `billspc.twoway`. What a plan says is
held to what the real run then did, and every safeguard is shown stopping the run it exists for, beside
a near miss that is let through (a delete just under the limit, a filter change that adds nothing)."""
from __future__ import annotations

import json
import re
import os
import shutil
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import needs_rclone, raw
from billspc import filters as filters_mod
from billspc import rclone, twoway
from billspc.rclone import Refused

pytestmark = needs_rclone


class Bench:
    def __init__(self, tmp: Path, key: str = "docs"):
        self.tmp = tmp
        self.state = tmp / "state"
        self.remote_dir = tmp / "remote"
        self.remote_dir.mkdir(exist_ok=True)
        if not (tmp / "pw").exists():
            (tmp / "pw").write_text(os.urandom(12).hex())
        self.pw = f"/bin/cat {tmp / 'pw'}"
        self.conf = tmp / "c.conf"
        if not self.conf.exists():
            for a in (["config", "encryption", "set"],
                      ["config", "create", "gd", "alias", f"remote={self.remote_dir}", "--non-interactive", "--no-output"]):
                assert raw(*a, "--config", str(self.conf), "--password-command", self.pw).returncode == 0
        self.local = tmp / f"local-{key}"
        self.local.mkdir()
        self.key = key
        self.ignore: list[str] = []

    def setup(self, **kw) -> twoway.Setup:
        fs = filters_mod.FilterSet(patterns=filters_mod.GlobRules.from_lines(self.ignore) if self.ignore
                                   else filters_mod.GlobRules(), folder=self.key)
        folder = twoway.Folder(key=self.key, local=self.local, remote=f"gd:{self.key}", filters=fs, **kw)
        return twoway.Setup(folder=folder, state_dir=self.state, config=self.conf, password_command=self.pw,
                            timeout=120)

    @property
    def remote(self) -> Path:
        return self.remote_dir / self.key

    def put(self, where: Path, name: str, text: str) -> Path:
        p = where / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p


@pytest.fixture
def tmp_path():
    """A short path: bisync names its listing files after both folders' full paths, and the one
    pytest makes under /var/folders is long enough to pass the 255 characters a file name may have."""
    d = Path(tempfile.mkdtemp(prefix="bp", dir="/tmp"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def bench(tmp_path, monkeypatch):
    monkeypatch.setattr(rclone, "TWOWAY_DIR", tmp_path / "state" / "twoway")
    monkeypatch.setattr(rclone, "PATH", "/usr/bin:/bin")
    return Bench(tmp_path)


def files(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}


def started(bench, n_local=12, n_remote=0):
    """A folder with n_local files here and n_remote on the remote, planned and accepted."""
    for i in range(n_local):
        bench.put(bench.local, f"f{i:02}.txt", f"local {i}")
    for i in range(n_remote):
        bench.put(bench.remote, f"r{i:02}.txt", f"remote {i}")
    s = bench.setup()
    p = twoway.plan(s)
    out = twoway.baseline(s, p["plan_id"])
    assert out["outcome"] == "done", out
    return s


def test_a_first_plan_moves_nothing_and_counts_each_way(bench):
    bench.put(bench.local, "a.txt", "12345")
    bench.put(bench.local, "sub/b.txt", "1234567")
    bench.put(bench.remote, "c.txt", "123")
    s = bench.setup()
    p = twoway.plan(s)
    assert p["kind"] == "baseline"
    # the marker is placed on both sides, and counts as one file going each way? no: it is on both already
    assert files(bench.remote) == {"c.txt", rclone.MARKER}
    assert files(bench.local) == {"a.txt", "sub/b.txt", rclone.MARKER}
    assert p["up"]["files"] == 2 and p["up"]["bytes"] == 12
    assert p["down"]["files"] == 1 and p["down"]["bytes"] == 3
    assert sorted(p["up"]["sample"]) == ["a.txt", "sub/b.txt"] and p["down"]["sample"] == ["c.txt"]
    assert p["delete_local"]["files"] == 0 and p["delete_remote"]["files"] == 0
    assert p["fits"] is True and sorted(p["marker_placed"]) == ["local", "remote"]
    assert twoway.status(s)["state"] == "planned"


def test_the_real_run_does_what_the_plan_said(bench):
    bench.put(bench.local, "a.txt", "12345")
    bench.put(bench.remote, "c.txt", "123")
    s = bench.setup()
    p = twoway.plan(s)
    out = twoway.baseline(s, p["plan_id"])
    assert out["outcome"] == "done"
    assert files(bench.local) == files(bench.remote) == {"a.txt", "c.txt", rclone.MARKER}
    assert out["up"]["bytes"] == p["up"]["bytes"] and out["down"]["bytes"] == p["down"]["bytes"]
    assert twoway.status(s)["state"] == "ready"


def test_a_yes_carries_only_to_the_plan_it_was_given_to(bench):
    bench.put(bench.local, "a.txt", "x")
    s = bench.setup()
    p = twoway.plan(s)
    with pytest.raises(Refused, match="not 'wrong'"):
        twoway.baseline(s, "wrong")
    bench.put(bench.local, "b.txt", "y")
    with pytest.raises(Refused, match="no baseline/resync plan|not"):
        twoway.baseline(s, "0" * 16)
    p2 = twoway.plan(s)
    assert p2["plan_id"] != p["plan_id"]
    with pytest.raises(Refused, match="not"):
        twoway.baseline(s, p["plan_id"])
    assert twoway.baseline(s, p2["plan_id"])["outcome"] == "done"


def test_a_plan_that_does_not_fit_the_disk_is_not_accepted(bench):
    bench.put(bench.remote, "big.bin", "x" * 1000)
    s = bench.setup(keep_free="99%")
    p = twoway.plan(s)
    assert p["fits"] is False and p["down"]["bytes"] == 1000
    with pytest.raises(Refused, match="no longer fits"):
        twoway.baseline(s, p["plan_id"])
    assert "big.bin" not in files(bench.local)


def test_a_plan_with_room_is_accepted_even_when_keep_free_is_large(bench):
    bench.put(bench.remote, "small.txt", "x")
    s = bench.setup(keep_free="1%")
    p = twoway.plan(s)
    assert p["fits"] is True
    assert twoway.baseline(s, p["plan_id"])["outcome"] == "done"
    assert "small.txt" in files(bench.local)


def test_an_ordinary_run_moves_both_ways_and_follows_a_rename(bench):
    s = started(bench)
    bench.put(bench.local, "new-here.txt", "mine")
    bench.put(bench.remote, "new-there.txt", "theirs")
    (bench.local / "f00.txt").rename(bench.local / "renamed.txt")
    out = twoway.run(s)
    assert out["outcome"] == "done", out
    assert (bench.remote / "new-here.txt").read_text() == "mine"
    assert (bench.local / "new-there.txt").read_text() == "theirs"
    assert "renamed.txt" in files(bench.remote) and "f00.txt" not in files(bench.remote)
    assert out["up"]["files"] >= 1 and out["down"]["files"] == 1


def test_a_run_that_would_delete_most_of_a_side_stops_and_deletes_nothing(bench):
    s = started(bench, n_local=20)
    for i in range(8):  # 8 of 21 files is 38%: over the 10% limit, and under rclone's own default of 50%
        (bench.local / f"f{i:02}.txt").unlink()
    before = files(bench.remote)
    out = twoway.run(s)
    assert out["outcome"] == "refused" and out["why"] == "max_delete", out
    assert files(bench.remote) == before
    # without the dry run in front, rclone's own limit stops the real run, and nothing is deleted
    out = twoway.run(s, dry_first=False)
    assert out["outcome"] == "failed" and out["why"] == "max_delete", out
    assert files(bench.remote) == before


def test_a_delete_under_the_limit_goes_through_and_the_remote_one_is_kept_here(bench):
    s = started(bench, n_local=20)
    (bench.local / "f00.txt").unlink()
    bench.remote.joinpath("f01.txt").unlink()
    out = twoway.run(s)
    assert out["outcome"] == "done", out
    assert "f00.txt" not in files(bench.remote) and "f01.txt" not in files(bench.local)
    kept = [p for p in (s.base / "removed").rglob("f01.txt")]
    assert len(kept) == 1 and kept[0].read_text() == "local 1"


def test_a_side_that_lost_its_marker_stops_the_run(bench):
    s = started(bench, n_local=10)
    bench.put(bench.local, "after.txt", "x")
    (bench.remote / rclone.MARKER).unlink()
    out = twoway.run(s)
    assert out["outcome"] in ("failed", "refused") and out["why"] == "marker_missing", out
    assert "after.txt" not in files(bench.remote)


def test_an_empty_remote_is_never_read_as_everything_deleted(bench):
    s = started(bench, n_local=10)
    for p in list(bench.remote.rglob("*")):
        if p.is_file():
            p.unlink()
    out = twoway.run(s)
    assert out["outcome"] != "done"
    assert len([f for f in files(bench.local) if f.startswith("f")]) == 10


def test_a_missing_local_marker_stops_before_rclone_runs(bench):
    s = started(bench)
    (bench.local / rclone.MARKER).unlink()
    out = twoway.run(s)
    assert out["outcome"] == "refused" and out["why"] == "marker_missing"
    with pytest.raises(Refused, match="marker file is missing"):
        twoway.plan(s)
    assert rclone.MARKER not in files(bench.local)


def test_an_unplugged_local_disk_is_not_created_for_the_first_run(bench):
    s = bench.setup()
    bench.local.rmdir()
    with pytest.raises(Refused, match="not a folder here"):
        twoway.plan(s)
    assert not bench.local.exists()


def test_a_changed_filter_list_is_refused_and_a_resync_is_a_plan_first(bench):
    s = started(bench, n_local=6)
    bench.put(bench.local, "keep.txt", "k")
    twoway.run(s)
    bench.ignore = ["*.tmp"]
    s2 = bench.setup()
    st = twoway.status(s2)
    assert st["state"] == "filters_changed" and any("tmp" in l for l in st["filters_change"]["added"])
    bench.put(bench.local, "work.tmp", "t")
    out = twoway.run(s2)
    assert out["outcome"] == "refused" and out["why"] == "filters_changed" and out["filters_change"]["added"]
    assert "work.tmp" not in files(bench.remote)
    with pytest.raises(Refused, match="resync"):
        twoway.plan(s2)
    # a file deleted on the remote since the last run comes back under a resync, and the plan says so
    (bench.remote / "f00.txt").unlink()
    p = twoway.plan(s2, resync=True)
    assert p["kind"] == "resync" and "only copies" in p["warning"]
    assert "f00.txt" in p["up"]["sample"], p
    assert twoway.baseline(s2, p["plan_id"])["outcome"] == "done"
    assert twoway.status(s2)["state"] == "ready"
    assert "work.tmp" not in files(bench.remote)
    assert twoway.run(s2)["outcome"] == "done"


@pytest.mark.parametrize("pattern", ["/leaves/", "/leaves", "leaves/"])
def test_a_folder_left_out_and_then_removed_here_stays_on_the_remote(bench, pattern):
    """A folder that is to stay on the remote alone. It is left out first and removed here after that. Its two files
    are under the share a run may delete, so nothing but the pattern keeps them. With the leading slash the pattern
    matched nothing, and the next run deleted both on the remote."""
    s = started(bench, n_local=30)
    bench.put(bench.local, "leaves/a.txt", "a")
    bench.put(bench.local, "leaves/in/b.txt", "b")
    twoway.run(s)
    bench.ignore = [pattern]
    s2 = bench.setup()
    assert twoway.baseline(s2, twoway.plan(s2, resync=True)["plan_id"])["outcome"] == "done"
    shutil.rmtree(bench.local / "leaves")
    for n in range(2):
        bench.put(bench.local, f"round{n}.txt", "x")
        out = twoway.run(s2)
        assert out["outcome"] == "done" and out["delete_remote"]["files"] == 0, out
        assert f"round{n}.txt" in files(bench.remote)
    assert {"leaves/a.txt", "leaves/in/b.txt"} <= files(bench.remote)
    assert not (bench.local / "leaves").exists()


def test_a_filter_change_in_one_folder_leaves_another_folder_alone(bench, tmp_path):
    a = started(bench, n_local=5)
    other = Bench(tmp_path, key="photos")
    b = started(other, n_local=5)
    bench.ignore = ["*.tmp"]
    assert twoway.status(bench.setup())["state"] == "filters_changed"
    assert twoway.status(b)["state"] == "ready"
    other.put(other.local, "p.txt", "p")
    assert twoway.run(b)["outcome"] == "done"
    assert a.base != b.base and (b.base / "work").exists() and (a.base / "work").exists()


def test_a_second_run_at_once_is_refused(bench):
    s = started(bench)
    with twoway._locked(s):
        with pytest.raises(Refused, match="already being"):
            twoway.run(s)


def test_a_folder_with_no_baseline_does_not_run(bench):
    s = bench.setup()
    assert twoway.run(s)["why"] == "no_baseline"


def test_a_run_cut_off_before_it_ended_is_picked_up_by_the_next_run(bench):
    s = started(bench)
    bench.put(bench.local, "after.txt", "x")
    st = twoway._read_state(s)
    st["running"] = {"since": "2026-01-01T00:00:00+00:00"}  # what a run killed after it began leaves
    twoway._write_state(s, st)
    assert twoway.status(s)["state"] == "interrupted"
    out = twoway.run(s)
    assert out["outcome"] == "done", out
    assert out["recovered"] == "2026-01-01T00:00:00+00:00"
    assert (bench.remote / "after.txt").exists()
    after = twoway.status(s)
    assert after["state"] == "ready" and after["last_run"]["recovered"] == "2026-01-01T00:00:00+00:00"
    assert "recovered" not in twoway.run(s)


def test_a_run_cut_off_for_real_is_recovered_by_the_next_one(bench):
    """A run killed while rclone works leaves its entry behind, and the next run finishes the job."""
    import signal
    import subprocess
    import sys
    s = started(bench, n_local=30)
    for i in range(30):
        bench.put(bench.local, f"big{i:02}.bin", "x" * 200_000)
    attrs = {"tmp": str(bench.tmp), "state": str(bench.state), "remote_dir": str(bench.remote_dir),
             "conf": str(bench.conf), "pw": bench.pw, "local": str(bench.local), "key": bench.key}
    code = (
        "import sys, json; sys.path[:0] = [%r, %r]\n"
        "from pathlib import Path\n"
        "from billspc import rclone, twoway\n"
        "import test_twoway as T\n"
        "a = json.loads(%r)\n"
        "rclone.TWOWAY_DIR = Path(a['state']) / 'twoway'\n"
        "b = T.Bench.__new__(T.Bench)\n"
        "b.tmp, b.state, b.remote_dir, b.conf = (Path(a[k]) for k in ('tmp', 'state', 'remote_dir', 'conf'))\n"
        "b.pw, b.local, b.key, b.ignore = a['pw'], Path(a['local']), a['key'], []\n"
        "twoway.run(b.setup(), dry_first=False)\n"
    ) % (str(Path(__file__).parent), str(Path(__file__).parents[1] / "src"), json.dumps(attrs))
    child = subprocess.Popen([sys.executable, "-c", code])
    for _ in range(200):
        if twoway._read_state(s).get("running"):
            break
        time.sleep(0.02)
    child.send_signal(signal.SIGKILL)
    child.wait()
    assert twoway._read_state(s).get("running"), "the run ended before it could be cut off"
    out = twoway.run(s)
    assert out["outcome"] == "done" and out["recovered"], out
    assert files(bench.remote) >= {f"big{i:02}.bin" for i in range(30)}


def test_the_marker_is_never_placed_again_once_a_folder_has_a_baseline(bench):
    s = started(bench)
    (bench.local / rclone.MARKER).unlink()
    with pytest.raises(Refused, match="never placed again"):
        twoway.place_marker(s)
    assert rclone.MARKER not in files(bench.local)


def test_the_trash_is_on_and_gdocs_are_skipped_in_the_line_that_runs(bench):
    s = bench.setup()
    line = twoway._args(s, filters_file=s.path("filters.txt"))
    assert "--drive-use-trash=true" in line and "--drive-skip-gdocs" in line and "--track-renames" in line
    assert "--force" not in line and "--resync" not in line
    rclone.check(line)


def test_plan_numbers_agree_with_what_an_ordinary_run_does(bench):
    s = started(bench, n_local=10)
    bench.put(bench.local, "a.txt", "aaaa")
    bench.put(bench.remote, "b.txt", "bbbbbb")
    p = twoway.plan(s)
    assert p["kind"] == "run" and p["up"]["bytes"] == 4 and p["down"]["bytes"] == 6
    out = twoway.run(s)
    assert out["up"]["bytes"] == 4 and out["down"]["bytes"] == 6


def test_the_config_and_the_command_read_a_folder_and_name_what_it_lacks(bench, tmp_path, capsys):
    from billspc import cli, config
    pwdir = tmp_path / "pws"
    pwdir.mkdir()
    (pwdir / "billspc-gd").write_text("x")
    toml = tmp_path / "config.toml"
    toml.write_text(f"""
[billspc]
state_dir = "{bench.state}"
password_store = "files"
password_dir = "{pwdir}"
[remotes.gd]
config = "{bench.conf}"
[folders.docs]
path = "{bench.local}"
remote = "gd"
remote_path = "/docs/"
max_delete = 7
keep_free = "20%"
[folders.bare]
path = "{bench.local}"
remote = "gd"
""")
    cfg = config.load(toml)
    cfg.apply()
    assert rclone.TWOWAY_DIR == bench.state / "twoway"
    one = cfg.twoway("docs")
    assert one.folder.remote == "gd:docs" and one.folder.max_delete == 7 and one.folder.keep_free == "20%"
    with pytest.raises(ValueError, match="remote_path"):
        cfg.twoway("bare")
    assert cli.main(["--config", str(toml), "twoway", "status", "docs"]) == 0
    assert '"state": "new"' in capsys.readouterr().out
    assert cli.main(["--config", str(toml), "twoway", "accept", "docs"]) == 2


def test_a_hold_stops_every_other_caller_and_lets_the_holder_work(bench):
    s = started(bench, n_local=10)
    assert twoway.status(s)["held"] is None
    with twoway.hold(s, "offload") as h:
        st = twoway.status(s)
        assert st["held"]["held_by"] == "offload" and st["held"]["since"]
        bench.put(bench.local, "x.txt", "x")
        assert twoway.run(s)["why"] == "held"
        with pytest.raises(Refused, match="held by offload"):
            twoway.plan(s)
        with pytest.raises(Refused, match="held by offload"):
            twoway.baseline(s, "0" * 16)
        with pytest.raises(Refused, match="already held by offload"):
            twoway.hold(s, "other").__enter__()
        p = twoway.plan(s, hold=h)
        assert p["up"]["sample"] == ["x.txt"]
        assert twoway.run(s, hold=h)["outcome"] == "done"
    assert twoway.status(s)["held"] is None
    assert twoway.run(s)["outcome"] == "done"


def test_a_hold_is_the_holders_process_and_changes_nothing_about_state(bench):
    s = started(bench)
    before = twoway.status(s)["state"]
    with twoway.hold(s, "offload"):
        assert twoway.status(s)["state"] == before == "ready"
    # a folder beside it is not held
    other = Bench(bench.tmp, key="photos")
    o = started(other, n_local=3)
    with twoway.hold(s, "offload"):
        assert twoway.run(o)["outcome"] == "done"


def test_the_hold_is_not_left_behind_by_a_holder_that_ends(bench):
    s = started(bench)
    h = twoway.hold(s, "offload")
    h.__enter__()
    assert twoway.run(s)["why"] == "held"
    h._fh.close()  # what the end of a process does: the lock goes with it
    assert twoway.status(s)["held"] is None
    assert twoway.run(s)["outcome"] == "done"


def test_the_listing_gives_every_two_way_folder_with_its_paths(bench, tmp_path):
    a = started(bench, n_local=2)
    other = Bench(tmp_path, key="photos")
    b = started(other, n_local=2)
    rows = twoway.listing({"docs": a, "photos": b})
    assert [r["folder"] for r in rows] == ["docs", "photos"]
    assert rows[0]["local"] == str(bench.local) and rows[0]["remote"] == "gd:docs" and rows[1]["state"] == "ready"


def _lock_data(lock: Path) -> dict:
    """What a lock file holds, or {} while rclone is still writing it."""
    try:
        data = json.loads(lock.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def cut_off_rclone(bench, s: twoway.Setup) -> Path:
    """Start a real bisync of this folder and kill it with SIGKILL as soon as its lock file appears,
    having stopped it first so it cannot finish in between. Return the lock file it left behind. The
    folder holds a few thousand files so that the run is still listing them when the lock is seen."""
    import signal
    for i in range(4000):
        bench.put(bench.local, f"many/f{i:04}.txt", f"{i}")
    bench.put(bench.local, "slow.bin", "x" * 150_000)
    proc = rclone.popen(twoway._args(s, filters_file=s.path("filters.txt"), backup=s.path("removed") / "cut"),
                        config=s.config, password_command=s.password_command, env=s.env)
    locks: list[Path] = []
    for _ in range(5000):
        locks = [l for l in (s.base / "work").glob("*.lck") if _lock_data(l).get("TimeExpires")]
        if locks or proc.poll() is not None:
            break
        time.sleep(0.001)
    if proc.poll() is None:
        proc.send_signal(signal.SIGSTOP)
    assert locks and proc.poll() is None, "rclone ended before it could be cut off"
    proc.send_signal(signal.SIGKILL)
    proc.wait()
    assert locks[0].exists(), "a killed rclone left no lock file"
    return locks[0]


def age_lock(lock: Path, minutes: int) -> None:
    """Move the lock's own times back, as if it had been left there that long ago."""
    data = _lock_data(lock)
    for key in ("TimeRenewed", "TimeExpires"):
        if data.get(key):
            # rclone writes up to nine fractional digits (and drops trailing zeros), and before Python 3.11
            # fromisoformat takes exactly three or six, so the fraction is made six digits long
            text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), data[key].replace("Z", "+00:00"))
            t = datetime.fromisoformat(text) - timedelta(minutes=minutes)
            data[key] = t.isoformat()
    lock.write_text(json.dumps(data))


def test_the_lock_a_killed_rclone_left_is_cleared_and_the_next_run_goes_ahead(bench):
    s = started(bench)
    lock = cut_off_rclone(bench, s)
    assert json.loads(lock.read_text()).get("TimeExpires"), "the run left a lock with no expiry"
    out = twoway.run(s, dry_first=False)
    assert out["outcome"] == "done", out
    assert out["lock_cleared"] == [lock.name]
    assert (bench.remote / "slow.bin").exists() and (bench.remote / "many" / "f3999.txt").exists()
    assert not list((s.base / "work").glob("*.lck"))
    assert "lock_cleared" not in twoway.run(s)


def test_rclone_alone_would_send_that_pair_to_a_resync_once_the_lock_expired(bench):
    """Why billspc clears the dead lock itself: with only --max-lock, an expired lock left before rclone
    wrote anything to recover from makes the next run mark the pair errored and ask for a resync."""
    s = started(bench)
    lock = cut_off_rclone(bench, s)
    age_lock(lock, 10)
    args = twoway._args(s, filters_file=s.path("filters.txt"))
    r = rclone.run(args, config=s.config, password_command=s.password_command, env=s.env, timeout=60)
    assert r.returncode != 0 and "cannot find prior" in r.stderr
    assert twoway.why(r.stderr, r.returncode) == "needs_resync"


def test_a_lock_held_by_a_live_rclone_is_kept_and_blocks_the_run(bench):
    import signal
    s = started(bench)
    for i in range(4000):
        bench.put(bench.local, f"many/f{i:04}.txt", f"{i}")
    proc = rclone.popen(twoway._args(s, filters_file=s.path("filters.txt"), backup=s.path("removed") / "live"),
                        config=s.config, password_command=s.password_command, env=s.env)
    try:
        for _ in range(5000):
            if any(_lock_data(l).get("PID") for l in (s.base / "work").glob("*.lck")) or proc.poll() is not None:
                break
            time.sleep(0.001)
        assert proc.poll() is None
        proc.send_signal(signal.SIGSTOP)  # alive, and still holding its lock
        out = twoway.run(s, dry_first=False)
        assert out["outcome"] != "done" and out["why"] == "locked", out
        assert list((s.base / "work").glob("*.lck")), "a live rclone's lock was removed"
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait()
    assert twoway.run(s, dry_first=False)["outcome"] == "done"


def test_an_unreadable_lock_is_left_alone_while_it_is_new_and_cleared_when_it_is_old(bench):
    s = started(bench)
    lock = s.base / "work" / "pair.lck"
    lock.write_text("")
    assert twoway.clear_dead_locks(s) == [] and lock.exists()
    os.utime(lock, (time.time() - 600, time.time() - 600))
    assert twoway.clear_dead_locks(s) == ["pair.lck"] and not lock.exists()


def test_every_line_that_runs_carries_the_lock_limit(bench):
    s = bench.setup()
    for kw in ({}, {"dry": True}, {"resync": True}):
        assert "--max-lock=2m" in twoway._args(s, filters_file=s.path("filters.txt"), **kw)


def test_a_caller_that_waited_for_the_run_lock_still_sees_a_hold_taken_meanwhile(bench):
    """The hold is tested under the run lock. A caller that has passed no check yet, and takes the lock
    after a hold began, is refused, which a test made before the lock would have let through."""
    s = started(bench)
    bench.put(bench.local, "x.txt", "x")
    with twoway._locked(s):
        # a hold cannot begin while a run or plan has the lock
        with pytest.raises(Refused, match="being planned or run"):
            twoway.hold(s, "offload").__enter__()
    h = twoway.hold(s, "offload")
    h.__enter__()
    try:
        # the earlier order of checks: look, then take the lock. Taking the lock first and looking after
        # is what plan and run do now, and they refuse
        with twoway._locked(s):
            pass
        assert twoway.run(s)["why"] == "held"
        with pytest.raises(Refused, match="held by offload"):
            twoway.plan(s)
    finally:
        h.__exit__(None, None, None)
    assert not (bench.remote / "x.txt").exists()
    assert twoway.run(s)["outcome"] == "done"


def test_a_lock_whose_id_now_belongs_to_another_pairs_rclone_is_cleared(bench, tmp_path):
    """After a restart process ids start again, so the id in a dead lock can be a live rclone that works
    for another folder. It is not this pair's run, and rclone would treat the lock as expired anyway."""
    import signal
    s = started(bench, n_local=4)
    other = Bench(tmp_path, key="photos")
    o = started(other, n_local=4)
    for i in range(4000):
        other.put(other.local, f"many/f{i:04}.txt", f"{i}")
    proc = rclone.popen(twoway._args(o, filters_file=o.path("filters.txt"), backup=o.path("removed") / "x"),
                        config=o.config, password_command=o.password_command, env=o.env)
    try:
        for _ in range(5000):
            if any(_lock_data(l).get("PID") for l in (o.base / "work").glob("*.lck")) or proc.poll() is not None:
                break
            time.sleep(0.001)
        assert proc.poll() is None
        proc.send_signal(signal.SIGSTOP)
        stale = s.base / "work" / "stale.lck"
        stale.write_text(json.dumps({"Session": "x", "PID": str(proc.pid), "TimeRenewed": "2026-01-01T00:00:00Z",
                                     "TimeExpires": "2026-01-01T00:02:00Z"}))
        assert twoway._runs_this_pair(proc.pid, o.path("work")) and not twoway._runs_this_pair(proc.pid, s.path("work"))
        assert twoway.clear_dead_locks(s) == ["stale.lck"] and not stale.exists()
        # and the other pair's own lock, held by that same live process, is kept
        assert list((o.base / "work").glob("*.lck")) and twoway.clear_dead_locks(o) == []
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait()


def test_a_work_folder_with_a_space_in_its_path_keeps_its_live_rclones_lock(tmp_path, monkeypatch):
    """The state folder of a real setup sits under a name such as "Application Support". ps prints the
    arguments joined by spaces, so a match that splits the line into words never finds such a folder, and
    a live run's lock would be read as dead and removed, which lets a second run start beside it."""
    import signal
    root = tmp_path / "Application Support" / "my sync"
    root.mkdir(parents=True)
    monkeypatch.setattr(rclone, "TWOWAY_DIR", root / "state" / "twoway")
    monkeypatch.setattr(rclone, "PATH", "/usr/bin:/bin")
    b = Bench(root)
    s = started(b, n_local=4)
    assert " " in str(s.path("work"))
    for i in range(4000):
        b.put(b.local, f"many/f{i:04}.txt", f"{i}")
    proc = rclone.popen(twoway._args(s, filters_file=s.path("filters.txt"), backup=s.path("removed") / "live"),
                        config=s.config, password_command=s.password_command, env=s.env)
    try:
        for _ in range(5000):
            if any(_lock_data(l).get("PID") for l in (s.base / "work").glob("*.lck")) or proc.poll() is not None:
                break
            time.sleep(0.001)
        assert proc.poll() is None
        proc.send_signal(signal.SIGSTOP)
        assert twoway._runs_this_pair(proc.pid, s.path("work"))
        # near misses: a folder that is this one plus a suffix, or this one cut short, is another pair's
        assert not twoway._runs_this_pair(proc.pid, Path(str(s.path("work")) + "2"))
        assert not twoway._runs_this_pair(proc.pid, Path(str(s.path("work"))[:-1]))
        assert not twoway._runs_this_pair(proc.pid, s.path("work").parent / "other work")
        assert twoway.clear_dead_locks(s) == [] and list((s.base / "work").glob("*.lck"))
        out = twoway.run(s, dry_first=False)
        assert out["outcome"] != "done" and out["why"] == "locked", out
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait()
    assert twoway.run(s, dry_first=False)["outcome"] == "done"

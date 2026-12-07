"""The read only share: what its command line holds, what stops it, and what real rclone does with it."""
from __future__ import annotations

import shutil
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

from conftest import needs_rclone, tool_env
from billspc import cli, rclone, share

GIB = 1024 ** 3


def line(tmp_path: Path, **kw) -> list[str]:
    given = {"cache_dir": tmp_path, "keep_free": "10%", "max_cache": "10%", "port": 2049,
             "size_of": lambda d: 1000 * GIB}
    given.update(kw)
    return share.command("gd", "Films", **given)


def value(args: list[str], flag: str) -> str:
    return next(a.split("=", 1)[1] for a in args if a.split("=", 1)[0] == flag)


def test_the_numbers_come_from_the_disk(tmp_path):
    large = line(tmp_path)
    assert value(large, "--vfs-cache-min-free-space") == f"{100 * GIB}B"
    assert value(large, "--vfs-cache-max-size") == f"{100 * GIB}B"
    small = line(tmp_path, size_of=lambda d: 200 * GIB)
    assert value(small, "--vfs-cache-min-free-space") == f"{20 * GIB}B"


def test_a_size_stays_the_same_on_any_disk(tmp_path):
    for total in (200 * GIB, 1000 * GIB):
        assert value(line(tmp_path, max_cache="20G", size_of=lambda d, t=total: t),
                     "--vfs-cache-max-size") == f"{20 * GIB}B"
    assert share.max_cache_bytes("512MiB", GIB) == 512 * 1024 ** 2
    assert share.max_cache_bytes("100%", 7 * GIB) == 7 * GIB


def test_what_was_read_stays_until_the_room_is_needed(tmp_path):
    assert value(line(tmp_path), "--vfs-cache-max-age") == "8760h"


def test_the_whole_line(tmp_path):
    """Every word of it, so a flag added or dropped is seen here."""
    assert line(tmp_path, port=20490) == [
        "serve", "nfs", "gd:Films", "--read-only", "--addr=127.0.0.1:20490", "--vfs-cache-mode=full",
        f"--cache-dir={tmp_path}", f"--vfs-cache-min-free-space={100 * GIB}B",
        f"--vfs-cache-max-size={100 * GIB}B", "--vfs-cache-max-age=8760h"]


def test_a_typed_line_cannot_start_a_server(tmp_path):
    with pytest.raises(rclone.Refused):
        rclone.check(line(tmp_path))


@pytest.mark.parametrize("remote, folder", [
    ("gd", ""), ("gd", "/"), ("gd", "."), ("gd", ".."), ("gd", "Films/.."), ("gd", "Films/../.."),
    ("gd,root_folder_id=x", "Films"), ("", "Films"), (":local", "Films"), ("-gd", "Films"), ("a/b", "Films")])
def test_never_a_whole_remote_or_a_made_up_one(tmp_path, remote, folder):
    with pytest.raises(rclone.Refused):
        share.command(remote, folder, cache_dir=tmp_path, keep_free="10%", max_cache="10%", port=2049,
                      size_of=lambda d: GIB)


def test_a_folder_keeps_its_name(tmp_path):
    assert share.source("gd", "/Media/Old films/") == "gd:Media/Old films"


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_a_port_that_is_none(tmp_path, port):
    with pytest.raises(rclone.Refused, match="port"):
        line(tmp_path, port=port)


@pytest.mark.parametrize("keep_free", ["", "10", "0%", "100%", "20G", None])
def test_no_free_share_no_start(tmp_path, keep_free):
    with pytest.raises(rclone.Refused, match="keep-free"):
        line(tmp_path, keep_free=keep_free)


@pytest.mark.parametrize("max_cache", ["", "20", "0G", "0%", "101%", "lots", None])
def test_no_size_limit_no_start(tmp_path, max_cache):
    with pytest.raises(rclone.Refused, match="max-cache"):
        line(tmp_path, max_cache=max_cache)


def test_a_missing_cache_folder_stops_the_start_and_is_not_created(tmp_path):
    gone = tmp_path / "unplugged" / "cache"
    with pytest.raises(rclone.Refused, match="no cache folder"):
        share.command("gd", "Films", cache_dir=gone, keep_free="10%", max_cache="10%", port=2049)
    assert not gone.parent.exists()
    with pytest.raises(rclone.Refused, match="full path"):
        share.disk_bytes(Path("cache"))


def config_file(tmp_path: Path) -> Path:
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[billspc]\nstate_dir = "{tmp_path}/state"\npassword_store = "files"\n'
                   f'[remotes.gd]\nconfig = "{tmp_path}/gd.conf"\n')
    return cfg


def test_the_command_prints_the_line_and_starts_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli.os, "execve", lambda *a: pytest.fail("--print started something"))
    rc = cli.main(["--config", str(config_file(tmp_path)), "share", "gd", "/Films/", "--cache", str(tmp_path),
                   "--keep-free", "10%", "--max-cache", "20G", "--port", "2049", "--print"])
    out = capsys.readouterr().out
    assert rc == 0
    assert " serve nfs gd:Films --read-only --addr=127.0.0.1:2049 " in out
    assert "--ask-password=false" in out


def test_the_command_refuses_the_whole_remote(tmp_path, capsys):
    rc = cli.main(["--config", str(config_file(tmp_path)), "share", "gd", "/", "--cache", str(tmp_path),
                   "--keep-free", "10%", "--max-cache", "20G", "--port", "2049", "--print"])
    assert rc == 1
    assert "never a whole remote" in capsys.readouterr().err


# ------------------------------------------------------------------------- what real rclone does

def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cached(cache: Path) -> int:
    return sum(f.stat().st_size for f in (cache / "vfs").rglob("*") if f.is_file())


#: rclone lets a file go from its cache a few seconds after the last read of it (about 6 s measured
#: with 1.75.2), so a cache still whole after this long is one rclone chose to keep
LONG_ENOUGH_S = 15


def read_through_the_cache(tmp_path: Path, *, keep_free: str, max_cache: str, total: int,
                           until=None) -> tuple[int, int]:
    """Read three files of 1 MiB through a cache carrying the share's own limits, and return the
    bytes cached right after and once rclone has looked at its limits (when `until` holds, or after
    LONG_ENOUGH_S with no `until`). `serve http` stands in for
    `serve nfs`, whose files cannot be read without mounting: the cache and its flags are the same."""
    src, cache = tmp_path / "src", tmp_path / "cache"
    src.mkdir()
    cache.mkdir()
    for n in range(3):
        (src / f"f{n}").write_bytes(bytes([n]) * 1024 ** 2)
    args = share.command("gd", "Films", cache_dir=cache, keep_free=keep_free, max_cache=max_cache,
                         port=free_port(), size_of=lambda d: total)
    flags = [a for a in args[3:] if not a.startswith("--addr")]
    port = free_port()
    proc = subprocess.Popen([rclone.binary(), "serve", "http", str(src), *flags, f"--addr=127.0.0.1:{port}",
                             "--vfs-cache-poll-interval=1s", "--config", str(tmp_path / "none.conf")],
                            env=tool_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.time() + 20
        while True:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2).read()
                break
            except OSError:
                assert time.time() < end and proc.poll() is None, "rclone did not start"
                time.sleep(0.1)
        for n in range(3):
            assert len(urllib.request.urlopen(f"http://127.0.0.1:{port}/f{n}", timeout=20).read()) == 1024 ** 2
        after_reading = cached(cache)
        if until is None:
            time.sleep(LONG_ENOUGH_S)
        else:
            end = time.time() + 3 * LONG_ENOUGH_S
            while time.time() < end and not until(cached(cache)):
                time.sleep(0.5)
        return after_reading, cached(cache)
    finally:
        proc.terminate()
        proc.wait(timeout=20)


@needs_rclone
def test_rclone_keeps_what_fits(tmp_path):
    read, later = read_through_the_cache(tmp_path, keep_free="1%", max_cache="1G", total=100 * 1024 ** 2)
    assert read == later == 3 * 1024 ** 2


@needs_rclone
def test_rclone_trims_to_the_size_limit(tmp_path):
    _, later = read_through_the_cache(tmp_path, keep_free="1%", max_cache="2M", total=100 * 1024 ** 2,
                                      until=lambda size: size <= 2 * 1024 ** 2)
    assert 0 < later <= 2 * 1024 ** 2


@needs_rclone
def test_rclone_empties_the_cache_when_the_disk_is_under_the_share(tmp_path):
    # a disk reported far larger than it is, so the share to keep free is more than is free
    more_than_free = shutil.disk_usage(tmp_path).free * 100
    _, later = read_through_the_cache(tmp_path, keep_free="50%", max_cache="1G", total=more_than_free,
                                      until=lambda size: size == 0)
    assert later == 0

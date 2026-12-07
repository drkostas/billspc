"""Show one folder of a remote to this machine, read only, with a cache that leaves the disk room.

`rclone serve nfs` offers a remote folder as a network share, and with --vfs-cache-mode=full it
keeps on disk what has been read, so reading it again downloads nothing. `command()` builds that
command line so that three things always hold:

- the disk that holds the cache keeps a share of itself free, a share the caller names,
- the cache also has a size limit of its own, in bytes or as a share of that disk,
- what was read stays until one of those two needs the room. rclone's own default drops a file an
  hour after it was last used, which would leave the size limit with nothing to do.

Every number is worked out from the disk that holds the cache, at the moment of starting, so the
same settings fit a small disk and a large one. A value that is missing or unreadable stops the
start. Nothing here has a default for how full a disk may get.

The free space rule is a target and not a wall. rclone looks at it once a minute and cannot drop a
file that is open.

NFS asks for no password, so the share listens on this machine only, refuses every write and serves
a folder, never a whole remote. Anything that runs on this machine, containers included, can read
that folder while the share is up.

A server is not one of the commands billspc.rclone checks, and that list still refuses `serve`.
There is no way to hand this module a flag: it writes the whole line itself, from a remote's name, a
folder, a cache folder, two limits and a port, and each of those is checked here.
"""
from __future__ import annotations

import math
import os
import re
import shutil
from pathlib import Path

from billspc import rclone
from billspc.rclone import Refused

#: how long a cached file is kept after its last use: a year, so that the two room limits decide
MAX_AGE = "8760h"
#: a size, in the binary units rclone uses (1K is 1024 bytes)
SIZE = re.compile(r"^(\d+(?:\.\d+)?)\s*([KMGT])(?:i?B)?$", re.IGNORECASE)
#: a share of the disk
SHARE = re.compile(r"^(\d+(?:\.\d+)?)\s*%$")
UNITS = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}


def _share(text: str) -> float | None:
    m = SHARE.match((text or "").strip())
    return float(m.group(1)) / 100 if m else None


def keep_free_bytes(text: str, disk_bytes: int) -> int:
    """The bytes to keep free, from a share such as "10%". Only a share is accepted, so the number
    follows the disk it is used on."""
    got = _share(text)
    if got is None or not 0 < got < 1:
        raise Refused(f"keep-free is a share of the disk above 0% and under 100%, such as 10%, not {text!r}")
    return math.ceil(disk_bytes * got)


def max_cache_bytes(text: str, disk_bytes: int) -> int:
    """The cache's own limit in bytes, from a size such as "20G" or a share such as "10%"."""
    got = _share(text)
    if got is not None and 0 < got <= 1:
        return math.ceil(disk_bytes * got)
    m = SIZE.match((text or "").strip())
    if m and float(m.group(1)) > 0:
        return math.ceil(float(m.group(1)) * UNITS[m.group(2).upper()])
    raise Refused(f"max-cache is a size above zero such as 20G, or a share of the disk up to 100%, not {text!r}")


def disk_bytes(cache_dir: Path) -> int:
    """The size of the disk that holds the cache folder.

    The folder has to exist already. It is never created here, so a disk that is not plugged in
    stops the start instead of the cache filling whatever disk its path would then land on."""
    if not os.path.isabs(str(cache_dir)):
        raise Refused(f"the cache folder is given as a full path, not {str(cache_dir)!r}")
    if not os.path.isdir(cache_dir):
        raise Refused(f"there is no cache folder at {cache_dir}: it is not created here, so that a disk "
                      "that is not plugged in stops the start")
    return shutil.disk_usage(cache_dir).total


def source(remote: str, folder: str) -> str:
    """"remote:folder" for a folder of a remote. The remote is a plain name, so no connection string
    or on-the-fly backend can point it elsewhere, and the folder is never the remote's top."""
    if not rclone.REMOTE_NAME.match(remote or ""):
        raise Refused(f"the remote is a plain name from the config, not {remote!r}")
    path = (folder or "").strip("/")
    if not path.strip(". ") or ".." in path.split("/"):
        raise Refused(f"a share shows one folder of a remote, never a whole remote, not {folder!r}")
    return f"{remote}:{path}"


def command(remote: str, folder: str, *, cache_dir: Path, keep_free: str, max_cache: str, port: int,
            size_of=disk_bytes) -> list[str]:
    """The arguments after `rclone` for the share of one folder of a remote.

    The flags with a number end in B. rclone reads a bare number as kibibytes, so without it a limit
    is a thousand times too large and never applies."""
    what = source(remote, folder)
    if not 0 < int(port) < 65536:
        raise Refused(f"the port is a number from 1 to 65535, not {port}")
    total = size_of(Path(cache_dir))
    free = keep_free_bytes(keep_free, total)
    most = max_cache_bytes(max_cache, total)
    return ["serve", "nfs", what, "--read-only", f"--addr=127.0.0.1:{int(port)}", "--vfs-cache-mode=full",
            f"--cache-dir={cache_dir}", f"--vfs-cache-min-free-space={free}B", f"--vfs-cache-max-size={most}B",
            f"--vfs-cache-max-age={MAX_AGE}"]

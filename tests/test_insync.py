"""Insync's databases read without a row reaching anyone, and no secret ever.

A database made the way Insync's are left when it quits (a writer killed while its WAL held the
newest commits) stands in for Insync's, with a rules table and an accounts table holding planted
tokens of each shape the reader knows, made at run time so no literal here looks like a key.
"""
from __future__ import annotations

import hashlib
import io
import json
import secrets
import sqlite3
import string
import subprocess
import sys
from pathlib import Path

import pytest

from billspc import insync as ir
from billspc._env import clean_env
from billspc.cli import main


def rand(n: int, alphabet: str = string.ascii_letters + string.digits + "-_") -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


PLANTED = {
    "a Google access token": "ya" + "29." + rand(60),
    "a Google refresh token": "1/" + "/" + rand(70),
    "a JSON web token": "ey" + "J" + rand(20) + "." + rand(30) + "." + rand(20),
    "a Microsoft token": "Ew" + "B" + rand(80, string.ascii_letters + string.digits + "+/"),
    "a long random string": rand(20, string.ascii_uppercase) + rand(20, string.ascii_lowercase) + rand(8, string.digits),
    "a long hexadecimal secret": secrets.token_hex(32),
    "a token inside an address": "https://example.org/dl?access" + "_token=" + secrets.token_hex(32),
    "a refresh value of hex": "refresh=" + secrets.token_hex(24),
    "a lowercase base32 run": rand(48, string.ascii_lowercase + "234567"),
}
PLAIN = ["node_modules", "/home/someone/Drive/Projects/site/src", "*.pyc", "Jane-Doe-Resume-CoverLetter-Final.pdf",
         "0d0e0f10-1111-4222-8333-944455556601", "someone@example.org", "Projects/3.Old Projects/**",
         "vault-20260114-042001.tar.gz.enc", "Data-Collection-2024-v2-final", "IMG_20260114_120102_HDR.jpg",
         "2026-01-14T12:49:03.123456+00:00", "example-drivesync-260115-project", 167, None, 3.5]


@pytest.mark.parametrize("what", list(PLANTED))
def test_planted_secret_is_caught(what):
    assert ir.secret_shaped(PLANTED[what]) is not None


@pytest.mark.parametrize("value", PLAIN)
def test_plain_value_is_not(value):
    assert ir.secret_shaped(value) is None


def test_bytes_and_hex_inside_a_value():
    assert ir.secret_shaped(b"\x00\x01sealed") is not None
    # only the reason proves the hex rule reads inside a value
    assert ir.secret_shaped("md5 " + secrets.token_hex(16)) == "a long hexadecimal secret"


WRITER = """
import sqlite3, os, signal, sys
db = sqlite3.connect(sys.argv[1]); db.execute("PRAGMA journal_mode=WAL"); db.execute("PRAGMA wal_autocheckpoint=0")
db.execute("CREATE TABLE ignore_rules(id INTEGER PRIMARY KEY, pattern TEXT, kind TEXT)")
db.executemany("INSERT INTO ignore_rules(pattern, kind) VALUES(?, ?)", [("node_modules", "name"), ("*.pyc", "glob"),
                                                                         (sys.argv[4], "glob")])
db.commit()
db.execute("CREATE TABLE accounts(email TEXT, access_token TEXT, refresh_token TEXT, blob BLOB)")
db.execute("INSERT INTO accounts VALUES(?, ?, ?, ?)", ("someone@example.org", sys.argv[2], sys.argv[3], b"\\x00sealed"))
db.commit()
os.kill(os.getpid(), signal.SIGKILL)
"""


@pytest.fixture
def left(tmp_path):
    """A data folder with an account database whose writer was killed with its WAL unfolded."""
    root = tmp_path / "Insync"
    (root / "data").mkdir(parents=True)
    db = root / "data" / "gd-1234.db"
    subprocess.run([sys.executable, "-c", WRITER, str(db), PLANTED["a Google access token"],
                    PLANTED["a Google refresh token"], PLANTED["a token inside an address"]],
                   env=clean_env("/usr/bin:/bin"), capture_output=True)
    (root / "settings.db").write_bytes(b"")
    assert (root / "data" / "gd-1234.db-wal").exists()
    return root, db


def digest(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else "-"


def test_schema_prints_names_and_never_a_row(left):
    root, db = left
    before = {p.name: digest(p) for p in (db, db.with_name(db.name + "-wal"))}
    buf = io.StringIO()
    moved = ir.show(ir.databases(root), root=root, out=buf)
    text = buf.getvalue()
    assert "ignore_rules: id, pattern, kind" in text
    assert "accounts: email, access_token, refresh_token, blob" in text
    assert not any(v in text for v in PLANTED.values()) and "node_modules" not in text and "example.org" not in text
    after = {p.name: digest(p) for p in (db, db.with_name(db.name + "-wal"))}
    assert moved == 0 and before == after
    assert sorted(str(p.relative_to(root)) for p in ir.databases(root)) == ["data/gd-1234.db", "settings.db"]
    assert ir.account_databases(root) == [db]


def test_default_reader_reads_only_the_preferences(left):
    _root, db = left
    assert ir.RULES_COLUMNS == {"sync_prefs": frozenset({"key", "encoded_value"})}
    with ir.Reader(db) as nothing:
        with pytest.raises(ir.Refused):
            nothing.rows("SELECT pattern FROM ignore_rules")


def test_rows_refuse_every_secret(left):
    _root, db = left
    with ir.Reader(db, allow={"ignore_rules": {"id", "pattern", "kind"},
                              "accounts": {"email", "access_token", "refresh_token", "blob"}}) as r:
        rules = r.rows("SELECT pattern, kind FROM ignore_rules ORDER BY id")
        assert rules[:2] == [("node_modules", "name"), ("*.pyc", "glob")]
        assert str(rules[2][0]).startswith("[refused: ") and r.refused == 1
        acct = r.rows("SELECT email, access_token, refresh_token, blob FROM accounts")[0]
        assert acct[0] == "someone@example.org"
        assert all(str(v).startswith("[refused: ") for v in acct[1:]) and r.refused == 4


@pytest.mark.parametrize("bad", ["SELECT email, access_token FROM accounts", "SELECT access_token AS pattern FROM accounts",
                                 "SELECT pattern FROM ignore_rules UNION SELECT refresh_token FROM accounts",
                                 "SELECT (SELECT access_token FROM accounts) FROM ignore_rules",
                                 "UPDATE ignore_rules SET pattern = 'x'", "DELETE FROM accounts",
                                 "SELECT 1; DELETE FROM accounts", "PRAGMA writable_schema = ON"])
def test_only_allowed_columns_and_only_select(left, bad):
    _root, db = left
    before = digest(db)
    with ir.Reader(db, allow={"ignore_rules": {"id", "pattern", "kind"}}) as r:
        with pytest.raises(ir.Refused):
            r.rows(bad)
        with pytest.raises(Exception):
            r.db.execute("DELETE FROM accounts")
    assert digest(db) == before


def prefs_db(path: Path, rules_text: str) -> Path:
    d = sqlite3.connect(path)
    d.execute("CREATE TABLE sync_prefs(key TEXT, encoded_value BLOB)")
    d.execute("INSERT INTO sync_prefs VALUES ('IGNORE_RULES', ?)", (json.dumps(rules_text).encode(),))
    d.execute("INSERT INTO sync_prefs VALUES ('PAUSED_STORAGES', ?)", (json.dumps(PLANTED["a JSON web token"]).encode(),))
    d.commit()
    d.close()
    return path


def test_ignore_rules(tmp_path):
    db = prefs_db(tmp_path / "gd-prefs.db", "# a comment\nnode_modules/\n*.log\n")
    assert ir.ignore_rules(db) == ["# a comment", "node_modules/", "*.log"]
    bad = prefs_db(tmp_path / "gd-bad.db", "*.log\n" + PLANTED["a Google access token"])
    with pytest.raises(ir.Refused) as e:
        ir.ignore_rules(bad)
    assert PLANTED["a Google access token"] not in str(e.value)


def test_cli_reads_rules_from_a_data_folder(tmp_path, capsys):
    root = tmp_path / "Insync"
    (root / "data").mkdir(parents=True)
    prefs_db(root / "data" / "gd-1.db", "*.log\nCache/\n")
    out = tmp_path / "ignore.txt"
    assert main(["insync", "rules", "--root", str(root), "--out", str(out)]) == 0
    assert out.read_text() == "*.log\nCache/\n"
    assert main(["insync", "schema", "--root", str(root)]) == 0
    assert "sync_prefs: key, encoded_value" in capsys.readouterr().out


def tree_db(path: Path, root: Path | None, items: list[tuple]) -> Path:
    """An account database laid out as Insync's: nodes, fs_items and cl_items. Each item is
    (node_id, parent_id, local name or None, local type, size, has a cloud row)."""
    d = sqlite3.connect(path)
    d.execute("CREATE TABLE nodes(node_id INTEGER PRIMARY KEY, parent_id INTEGER, sync_flags INTEGER)")
    d.execute("CREATE TABLE fs_items(node_id INTEGER, fs_name TEXT, fs_type TEXT, fs_mtime REAL, fs_size INTEGER, "
              "fs_ino INTEGER, fs_flags INTEGER)")
    d.execute("CREATE TABLE cl_items(node_id INTEGER PRIMARY KEY, cl_id TEXT, cl_name TEXT, cl_type TEXT, cl_mtime REAL, "
              "cl_size INTEGER, cl_mime_type TEXT, cl_checksum TEXT, cl_flags INTEGER)")
    d.execute("CREATE TABLE sync_prefs(key TEXT, encoded_value BLOB)")
    # Insync's own indexes: a scan through one reads the row id with an empty column name
    for col in ("cl_id", "cl_name", "cl_type"):
        d.execute(f"CREATE INDEX cl_items_{col} ON cl_items({col})")
    d.execute("INSERT INTO nodes VALUES (?, NULL, 7)", (ir.ROOT_NODE,))
    if root is not None:
        d.execute("INSERT INTO fs_items(node_id, fs_name, fs_type) VALUES (?, ?, 'D')", (ir.ROOT_NODE, str(root)))
    d.execute("INSERT INTO cl_items(node_id, cl_id, cl_name, cl_type) VALUES (?, 'root', 'My Drive', 'F')",
              (ir.ROOT_NODE,))
    for node, parent, name, kind, size, cloud in items:
        if parent != "no node":
            d.execute("INSERT INTO nodes VALUES (?, ?, 3)", (node, parent))
        if name is not None:
            d.execute("INSERT INTO fs_items(node_id, fs_name, fs_type, fs_size) VALUES (?, ?, ?, ?)",
                      (node, name, kind, size))
        if cloud:
            d.execute("INSERT INTO cl_items(node_id, cl_id, cl_name, cl_type, cl_size, cl_checksum) "
                      "VALUES (?, ?, ?, ?, ?, ?)", (node, rand(28), name or "cloud-only", "B", size, secrets.token_hex(16)))
    d.commit()
    d.close()
    return path


@pytest.fixture
def synced(tmp_path):
    """A local folder and its record: some synced files still here, some gone, and the cases that
    are not a synced file at all."""
    root = tmp_path / "Drive"
    (root / "Projects" / "site").mkdir(parents=True)
    (root / "Projects" / "site" / "index.html").write_text("kept")
    (root / "notes.txt").write_text("kept")
    secret = PLANTED["a long random string"]
    db = tree_db(tmp_path / "gd-1.db", root, [
        (1, ir.ROOT_NODE, "Projects", "D", 0, True),
        (2, 1, "site", "D", 0, True),
        (3, 2, "index.html", "R", 4, True),              # synced, still here
        (4, ir.ROOT_NODE, "notes.txt", "R", 4, True),     # synced, still here
        (5, 2, "old.css", "R", 300, True),               # synced, gone
        (6, ir.ROOT_NODE, "Archive", "D", 0, True),       # a synced folder, gone with its file
        (7, 6, "report.pdf", "R", 5000, True),
        (8, 1, "node_modules", "D", 0, True),
        (9, 8, "left-pad.js", "R", 70, True),             # gone, and the caller keeps it out of every sync
        (10, ir.ROOT_NODE, secret, "R", 12, True),        # gone, with a name shaped like a secret
        (11, 2, "draft.md", "R", 9, False),               # a local row only: never synced
        (12, 2, None, "R", 0, True),                      # a cloud row only: never on this computer
        (13, "no node", "stale.txt", "R", 8, True),       # rows left with no node
        (14, 99, "orphan.txt", "R", 8, True),             # a parent the record does not hold
    ])
    return root, db, secret


def test_synced_gone_lists_what_a_restart_may_delete(synced):
    root, db, secret = synced
    seen = set()
    g = ir.synced_gone(db, skip=lambda top, rel: seen.add(top) or "node_modules" in rel.split("/"))
    assert g.root == root and seen == {root}
    assert [x.path for x in g.gone] == ["Archive/report.pdf", "Projects/site/old.css",
                                        f"[refused: {ir.secret_shaped(secret)}]"]
    assert g.gone_bytes == 5000 + 300 + 12
    assert g.synced == 6 and g.skipped == 1 and g.unplaced == 2
    assert all(secret not in x.path for x in g.gone)


def test_a_file_put_back_is_no_longer_gone(synced):
    root, db, _secret = synced
    (root / "Archive").mkdir()
    (root / "Archive" / "report.pdf").write_text("back")
    assert "Archive/report.pdf" not in [x.path for x in ir.synced_gone(db).gone]


def test_a_record_with_no_local_folder_places_nothing(tmp_path):
    db = tree_db(tmp_path / "gd-2.db", None, [(1, ir.ROOT_NODE, "a.txt", "R", 1, True)])
    g = ir.synced_gone(db)
    assert g.root is None and g.gone == [] and g.unplaced == 1 and g.synced == 0


def test_a_loop_in_the_tree_is_unplaced(tmp_path):
    db = tree_db(tmp_path / "gd-3.db", tmp_path, [(1, 2, "a", "D", 0, True), (2, 1, "b", "D", 0, True),
                                                  (3, 2, "c.txt", "R", 1, True)])
    assert ir.synced_gone(db).unplaced == 1


def test_synced_gone_reads_no_cloud_name_or_checksum(synced, monkeypatch):
    _root, db, _secret = synced
    assert "cl_name" not in ir.TREE_COLUMNS["cl_items"] and "cl_checksum" not in ir.TREE_COLUMNS["cl_items"]
    with ir.Reader(db, ir.TREE_COLUMNS) as r, pytest.raises(ir.Refused):
        r.rows("SELECT cl_checksum FROM cl_items")


def test_cli_gone_names_what_is_gone_and_exits_one(synced, capsys):
    root, db, _secret = synced
    assert main(["insync", "gone", str(db)]) == 1
    out = capsys.readouterr().out
    # no skip here, so the file under node_modules counts too
    assert "4 gone from this computer" in out and "Archive/report.pdf" in out
    (root / "Archive").mkdir()
    for rel in ("Archive/report.pdf", "Projects/site/old.css", "Projects/node_modules/left-pad.js"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x")
    clean = tree_db(root.parent / "gd-clean.db", root, [(1, ir.ROOT_NODE, "notes.txt", "R", 4, True)])
    assert main(["insync", "gone", str(clean)]) == 0

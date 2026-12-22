"""FT-07-021..028. Each comparison uses identical raw syscall paths."""
from collections import Counter
import errno
import os
from pathlib import Path
import subprocess
import sys

from matrix import check_mixed, clean, mixed
from worker import ALL, touch, write


def prepare():
    for directory in ("cache", "cache/sub", "cache2", "Cache", "other", "d", "d/sub", "d/sub/sub"):
        Path(directory).mkdir()
    for name in ("cache/entry", "cache/sub/x", "cache2/x", "Cache/x", "exact", "exact2",
                 "d/a.log", "d/sub/a.log", "d/sub/sub/a.log", "d/a.txt", "foo.pyc",
                 "d/sub/q.pyc", "secret", "d/secret", "d/sub/secret", "repeated"):
        write(name, b"data")


PATHS = ("cache", "cache/sub/x", "cache2/x", "Cache/x", "./cache/entry", "exact", "exact2",
         "d/a.log", "d/sub/a.log", "d/sub/sub/a.log", "d/a.txt", "foo.pyc", "d/sub/q.pyc",
         "secret", "d/secret", "d/sub/secret")
MOVES = (("cache/a", "cache/b"), ("cache/b", "other/b"), ("other/b", "out"),
         ("out", "cache/c"), ("cache/c", "out2"), ("out2", "out3"),
         ("cache/missing", "cache/q"), ("cache/missing", "q"))
LONG = "./" + "x" * 138


async def operations():
    paths = (*PATHS, str(Path("cache/sub/x").absolute()), str(Path("d/sub/q.pyc").absolute()))
    for name in paths:
        os.close(os.open(name, os.O_RDONLY))
    for flags in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR, os.O_CREAT | os.O_RDWR, os.O_WRONLY | os.O_TRUNC):
        os.close(os.open("cache/entry", flags, 0o600))
    touch("cache/created")
    try:
        os.open("cache/absent", os.O_RDONLY)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("missing file exists")
    write("cache/entry", b"abcd")
    with open("cache/entry", "rb", buffering=0) as f:
        assert f.read(4) == b"abcd"
    touch("cache/a")
    for src, dst in MOVES:
        try:
            os.rename(src, dst)
        except FileNotFoundError:
            assert src == "cache/missing"
        else:
            assert src != "cache/missing"
    os.remove("out3")
    os.remove("cache/created")
    # The two valid programs refer to the same executable via different raw paths.
    for program, arg in (("/bin/true", "a"), ("/bin/true", "x" * 300),
                         ("/usr/bin/true", "/bin/true"), ("./missing", "a"), (LONG, "a")):
        try:
            subprocess.run([program, arg], timeout=5, check=True)
        except FileNotFoundError:
            assert program in ("./missing", LONG)
        else:
            assert program in ("/bin/true", "/usr/bin/true")


def verify(w, label, excluded):
    events = w.events(label)
    opens = Counter(e["payload"]["filepath"] for e in events if e["event_type"] == 1)
    expected = Counter((*PATHS, str(Path("cache/sub/x").absolute()), str(Path("d/sub/q.pyc").absolute()),
                        "cache/created", "cache/absent", "cache/a"))
    expected["cache/entry"] = 7
    for path, count in expected.items():
        assert opens[path] == (0 if path in excluded else count), (label, path, opens[path], count)
    if "cache/absent" not in excluded:
        assert any(e["payload"].get("filepath") == "cache/absent" and
                   e["payload"]["syscall_errno"] == errno.ENOENT for e in events)
    for kind, n in ((2, 1), (8, 2), (9, 1)):
        found = [e for e in events if e["event_type"] == kind and e["payload"]["filepath"] == "cache/entry"]
        assert len(found) == n, (kind, found)
        if kind != 8:
            assert found[0]["payload"]["total_bytes"] == 4
    moves = [(e["payload"]["source_path"], e["payload"]["destination_path"])
             for e in events if e["event_type"] == 3]
    assert Counter(moves) == Counter((s, d) for s, d in MOVES if label != "patterns" or
                                      not (s.startswith(("cache/", "other/")) and
                                           d.startswith(("cache/", "other/")))), moves
    programs = [e["payload"] for e in events if e["event_type"] == 4]
    for name, n in (("/bin/true", 2), ("./missing", 1), ("/usr/bin/true", 1)):
        target = 0 if label == "patterns" and name != "/usr/bin/true" else n
        assert sum(p["filename"] == name for p in programs) == target, (label, name, programs)
    assert sum(bool(p["filename_truncated"]) for p in programs) == 1
    if label != "patterns":
        assert any(p["filename"] == "/bin/true" and p["command_truncated"] for p in programs)


async def filters(w):
    h = w.h
    await w.invoke("open_baseline", mixed)
    h.stop()
    check_mixed(w, "open_baseline", ALL)
    for k in ALL:
        w.start(ALL, {k: ["/bin/true" if k == 4 else "mix/"]})
        label = f"exclude{k}"
        await w.invoke(label, mixed)
        h.stop()
        check_mixed(w, label, ALL, {k})
        w.check(label)
    w.start(ALL)
    await w.invoke("open_restored", mixed)
    h.stop()
    check_mixed(w, "open_restored", ALL)
    w.check("FT-07-021")
    prepare()
    absolute_pyc = str(Path("d/sub/q.pyc").absolute())
    absolute_cache = str(Path("cache/sub/x").absolute())
    for label, rules, excluded in (
        ("empty", {}, set()),
        ("patterns", {1: ["cache/", "exact", "d/*.log", "**/*.pyc", "**/*/secret"],
                      3: ["cache/", "other/"], 4: ["/bin/true", "./missing", "./x*"]},
         {"cache", "cache/sub/x", "cache/entry", "cache/absent", "cache/created", "cache/a",
          "exact", "d/a.log", "foo.pyc", "d/sub/q.pyc", absolute_pyc, "d/secret", "d/sub/secret"}),
        ("recursive", {1: ["d/**/*.log", str(Path("cache").absolute()) + "/"]},
         {absolute_cache, "d/a.log", "d/sub/a.log", "d/sub/sub/a.log"}),
        ("restored", {}, set()),
    ):
        w.start(ALL, rules)
        await w.invoke(label, operations)
        h.stop()
        verify(w, label, excluded)
        w.check(label)
    w.check("FT-07-022..026")

    if os.execve in os.supports_fd:
        async def by_fd():
            # Replace only the child, never the test worker.
            code = "import os; fd=os.open('/bin/true',os.O_RDONLY); os.execve(fd,['by-fd'],{})"
            subprocess.run([sys.executable, "-I", "-S", "-c", code], timeout=5, check=True)

        for label, rules in (("exec_fd", []), ("exec_fd_filtered", ["**"])):
            w.start([4], {4: rules})
            await w.invoke(label, by_fd)
            h.stop()
            records = [e["payload"] for e in w.events(label)]
            kept, = [p for p in records if p["syscall_name"] == "execveat" and not p["filename"]]
            assert kept["flags"] & 0x1000 and kept["syscall_errno"] == 0 and kept["dirfd"] >= 0
            assert kept["full_command"] == "by-fd"
            assert len(records) == (1 if rules else 2), records
        w.check("FT-07-026 execveat")
    else:
        w.note("unavailable", label="FT-07-026", reason="os.execve does not support fd")

    async def repeated():
        with open("repeated", "rb", buffering=0) as f:
            assert f.read(2) + f.read(2) == b"data"

    for label, rules in (("base_read", []), ("duplicate", ["repeated", "repeated"]),
                         ("overlap", ["rep*", "repeated"]), ("restored_read", [])):
        w.start([9], {9: rules})
        before = h.cmd("stats")
        await w.invoke(label, repeated)
        after = h.stop()
        clean(before, after)
        assert after["output_dropped_records"] == before["output_dropped_records"]
        assert after["filtered_records"] - before["filtered_records"] == int(bool(rules))
        assert after["enqueued_events"] - before["enqueued_events"] == int(not rules)
        if rules:
            assert not w.events(label)
        else:
            event, = w.events(label)
            assert event["payload"]["count"] == 2 and event["payload"]["total_bytes"] == 4
        w.note("filters", label=label, before=before, after=after)
    w.check("FT-07-027..028")

"""Live configuration changes, selection, blacklist and bounded backpressure."""
from collections import Counter
import errno
import os
from pathlib import Path
import subprocess

from host import save
from worker import ALL, selected, touch, write

ERRORS = ("backend_errors", "invalid_records", "aggregate_overflow", "kernel_ring_dropped")


def clean(before, after, *, overflow=False):
    for key in ERRORS + (() if overflow else ("queue_dropped_events",)):
        assert after[key] == before[key], (key, before, after)


async def opens(w, label, names):
    async def body():
        for name in names:
            touch(name)
        return "ok"

    await w.invoke(label, body)
    w.note("opened", label=label, names=names)
    assert all(Path(p).is_file() for p in names)


async def queue_limits(w):
    h = w.h
    await opens(w, "warmup", ["warm"])
    h.stop()

    async def low(label):
        initial = h.cmd("stats")
        await opens(w, label, [label])
        end = h.wait(lambda s: s["delivered_events"] > initial["delivered_events"])
        clean(initial, end)
        assert end["output_dropped_records"] == initial["output_dropped_records"]
        assert [(e["event_type"], e["payload"]["filepath"]) for e in w.events(label)] == [(1, label)]

    w.start([1])
    await low("baseline")
    h.stop()
    w.check("FT-09-001")
    for name, opts in (("count", dict(queue_capacity=1)), ("bytes", dict(max_queue_bytes=1024))):
        w.start([1], **opts)
        await low(name + "_low")
        before = h.cmd("pause")
        assert before["queued_events"] == before["queued_bytes"] == 0
        files = [f"{name}-{i:02}" for i in range(10)]
        await opens(w, name, files)
        full = h.wait(lambda s: s["enqueued_events"] - before["enqueued_events"] +
                      s["queue_dropped_events"] - before["queue_dropped_events"] >= len(files))
        assert full["delivered_events"] == before["delivered_events"]
        assert full["queue_dropped_events"] - before["queue_dropped_events"] == 9, full
        assert full["queued_events"] == 1
        if name == "bytes":
            assert 512 < full["queued_bytes"] <= 1024
        else:
            assert full["queued_bytes"] * 10 < 16777216
        after = h.cmd("resume")
        assert after["queued_events"] == after["queued_bytes"] == 0
        clean(before, after, overflow=True)
        assert after["output_dropped_records"] == before["output_dropped_records"]
        assert [(e["event_type"], e["payload"]["filepath"]) for e in w.events(name)] == [(1, files[0])]
        w.note("overflow", label=name, before=before, full=full, after=after)
        await low(name + "_recovered")
        h.stop()
        w.check("FT-09-002" if name == "count" else "FT-09-003")
    # An escaped argument gives a real, measurable event larger than the 1 KiB minimum.
    async def large():
        subprocess.run(["/bin/true", "\t" * 120], timeout=5, check=True)

    for label, limit in (("measure", 16777216), ("single", 1024)):
        w.start([4], max_queue_bytes=limit)
        before = h.cmd("pause")
        assert before["queued_events"] == before["queued_bytes"] == 0
        await w.invoke(label, large)
        full = h.wait(lambda s: s["enqueued_events"] - before["enqueued_events"] +
                      s["queue_dropped_events"] - before["queue_dropped_events"] >= 1)
        assert full["queued_events"] == int(label == "measure")
        assert full["queue_dropped_events"] - before["queue_dropped_events"] == int(label == "single")
        assert full["queued_bytes"] > 1024 if label == "measure" else full["queued_bytes"] == 0
        after = h.cmd("resume")
        clean(before, after, overflow=True)
        assert after["output_dropped_records"] == before["output_dropped_records"]
        assert after["queued_events"] == after["queued_bytes"] == 0
        w.note("single_event", label=label, before=before, full=full, after=after)
        if label == "measure":
            event, = w.events(label)
            assert event["payload"]["full_command"].endswith("\t" * 120)
        else:
            assert not w.events(label)
            async def small():
                subprocess.run(["/bin/true"], timeout=5, check=True)
            await w.invoke("small", small)
            h.wait(lambda s: s["delivered_events"] > after["delivered_events"])
            event, = w.events("small")
            assert event["payload"]["filename"] == "/bin/true"
        h.stop()
    w.check("FT-09-003 single")
    w.start([1])
    await low("restored")
    h.stop()
    w.check("FT-09-004..005")


async def mixed():
    os.mkdir("mix")
    fd = os.open("mix/file", os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o600)
    try:
        assert os.write(fd, b"abcd") == 4 and os.pread(fd, 4, 0) == b"abcd"
        os.ftruncate(fd, 2)
    finally:
        os.close(fd)
    os.rename("mix/file", "mix/new")
    subprocess.run(["/bin/true"], check=True, timeout=5)
    os.unlink("mix/new")
    os.rmdir("mix")
    return "ok"


def check_mixed(w, label, kinds, excluded=()):
    expected = Counter(k for k in (*kinds, 8) if k in kinds and k not in excluded)
    observed = Counter()
    for e in w.events(label):
        kind, p = e["event_type"], e["payload"]
        assert kind in kinds, (label, kind)
        if p.get("filepath") in ("mix", "mix/file", "mix/new") or p.get("filename") == "/bin/true":
            observed[kind] += 1
            if kind in (2, 9):
                assert p["total_bytes"] == 4
    assert observed == expected, (label, observed, expected)


async def switches(w):
    h = w.h
    await w.invoke("both", mixed)
    h.stop()
    check_mixed(w, "both", ALL)
    await w.invoke("probe_only", mixed)
    assert not w.events("probe_only")
    w.check("FT-07-019")
    for kind in ALL:
        w.start([kind])
        label = f"only{kind}"
        await w.invoke(label, mixed)
        h.stop()
        check_mixed(w, label, [kind])
        w.check(label)
    w.check("FT-07-010..012")
    for label, kinds in (("pair", [1, 2]), ("eight", ALL[:-1]), ("nine", ALL)):
        w.start(kinds)
        await w.invoke(label, mixed)
        if label == "pair":
            async def truncate():
                write("truncate")
            await w.invoke("truncate", truncate)
        h.stop()
        check_mixed(w, label, kinds)
    assert sorted(e["event_type"] for e in w.events("truncate")) == [1, 2]
    w.check("FT-07-013..014")

    async def child():
        subprocess.run(["/bin/sh", "-c", "printf abc >child"], check=True, timeout=5)
        assert Path("child").read_bytes() == b"abc"

    w.start([k for k in ALL if k != 4])
    await w.invoke("child", child)
    h.stop()
    assert not any(e["event_type"] == 4 for e in w.events("child"))
    ev, = [e for e in w.events("child") if e["event_type"] == 2 and e["payload"]["filepath"] == "child"]
    assert ev["pid"] != os.getpid() and ev["payload"]["total_bytes"] == 3
    w.check("FT-07-015")

    path = w.start([1])
    save(path, dict(events=selected([1, 9], {1: ["mix/"]}), procfs_root=h.visible(h.view),
                    discovery_interval_ms=100))
    h.cmd("set", h.visible(path), -errno.EBUSY)
    await w.invoke("unchanged", mixed)
    h.stop()
    check_mixed(w, "unchanged", [1])
    h.cmd("set", h.visible(path))
    h.cmd("start")
    h.ready()
    await w.invoke("changed", mixed)
    h.stop()
    check_mixed(w, "changed", [1, 9], {1})
    w.check("FT-07-016")
    bad = h.out / "bad.json"
    bad.write_text("{")
    h.cmd("set", h.visible(bad), -errno.EINVAL)
    h.cmd("set", h.visible(h.out / "missing"), -errno.ENOENT)
    loop = h.out / "unopenable"
    loop.symlink_to(loop.name)
    try:
        h.cmd("set", h.visible(loop), -errno.ELOOP)
        assert "cannot open configuration file" in h.history[-1]["error"]
    finally:
        loop.unlink()
    for rule in ("", "a\0b", "a**b", "***"):
        save(bad, {"events": selected([1], {1: [rule]})})
        h.cmd("set", h.visible(bad), -errno.EINVAL)
        assert "AGENTSIGHT_SELECT_FILE_OPEN[0]" in h.history[-1]["error"]
    h.cmd("start")
    h.ready()
    await w.invoke("retained", mixed)
    h.stop()
    check_mixed(w, "retained", [1, 9], {1})
    w.start([1, 2])

    async def across():
        write("old")
        h.stop()
        w.start([1, 9])
        write("inflight")

    await w.invoke("across", across)
    await w.invoke("new", mixed)
    h.stop()
    old = [(e["event_type"], e["payload"].get("filepath")) for e in w.events("across")]
    assert old.count((2, "old")) == old.count((1, "old")) == 1 and old.count((1, "inflight")) <= 1
    assert not any(e["payload"].get("filepath") in ("old", "inflight") for e in w.events("new"))
    check_mixed(w, "new", [1, 9])
    w.check("FT-07-017..018")


async def exercise(w):
    if w.args.suite == "switch":
        await switches(w)
    elif w.args.suite == "queue":
        await queue_limits(w)
    else:
        from filters import filters
        await filters(w)

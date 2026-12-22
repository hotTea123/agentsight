"""FD, task attribution, delayed operations and pre-existing instances."""
import asyncio
import errno
import os
from pathlib import Path
import socket
import subprocess
import threading

from openjiuwen.extensions.observability.span_context import get_current_tool_span

from worker import clock, ident, tool, touch, write


def matches(w, label, path, kind):
    return [e for e in w.events(label) if e["event_type"] == kind and e["payload"].get("filepath") == path]


async def lifecycle(w):
    async def b():
        await asyncio.sleep(0)
        write("b")

    after = tool("postinstalled", b)
    w.note("created", instance=id(after), before_install=False)
    returned = {}

    async def call(name, mode="ok", raises=None):
        w.pre_args = (name, mode)
        returned[name] = await w.invoke(name, instance=w.a, raises=raises)
        assert Path(name).read_bytes() == (b"" if mode == "open" else b"abc")

    await call("first")
    await w.invoke("b", instance=after)
    await call("again")
    for i in range(3):
        await call(f"repeat{i}", "open")
        touch(f"outside{i}")
    for mode, exc in (("fail", ValueError), ("cancel", asyncio.CancelledError)):
        await call(mode, mode, exc)
        write("outside-" + mode)
        await call("recovered-" + mode)

    denied = Path("private")
    denied.write_bytes(b"test")
    denied.chmod(0)
    async def forbidden():
        try:
            fd = os.open("private", os.O_RDONLY)
        except PermissionError as exc:
            w.note("open_denied", errno=exc.errno, uid=os.geteuid())
            assert exc.errno == errno.EACCES
        else:
            os.close(fd)
            raise AssertionError("fixture was readable")
    try:
        await w.invoke("denied", forbidden)
    finally:
        denied.chmod(0o600)

    async def descriptors():
        assert os.write(w.pre_fd, b"x") == 1
        r, s = os.pipe()
        try:
            assert os.write(s, b"p") == 1 and os.read(r, 1) == b"p"
        finally:
            os.close(r)
            os.close(s)
        a, b = socket.socketpair()
        with a, b:
            assert os.write(a.fileno(), b"z") == 1 and os.read(b.fileno(), 1) == b"z"
        with open("/dev/null", "wb", buffering=0) as f:
            assert f.write(b"d") == 1
        with open("stdout", "wb") as out, open("stderr", "wb") as err:
            subprocess.run(["/bin/sh", "-c", "printf abc; printf defg >&2"],
                           stdout=out, stderr=err, timeout=5, check=True)
        assert Path("stdout").read_bytes() == b"abc" and Path("stderr").read_bytes() == b"defg"
        w.note("fd_checks", pre_fd=w.pre_fd, pipe=1, socketpair=1, device=1, stdout=3, stderr=4)

    await w.invoke("fds", descriptors)
    tasks = {}
    async def aggregate():
        async def child(fd, count, data):
            tasks[id(asyncio.current_task())] = (count, len(data) * count)
            for _ in range(count):
                assert os.write(fd, data) == len(data)
                await asyncio.sleep(0)
        with open("shared", "wb", buffering=0) as f:
            await asyncio.gather(child(f.fileno(), 2, b"abc"), child(f.fileno(), 3, b"1234"))
        w.note("tasks", expected=tasks, tid=threading.get_native_id())

    await w.invoke("tasks", aggregate)
    await asyncio.sleep(.55)
    w.h.stop()
    for name in ("first", "b", "again", "fail", "cancel", "recovered-fail", "recovered-cancel"):
        assert len(matches(w, name, name, 1)) == 1
        writes = matches(w, name, name, 2)
        assert len(writes) == 1 and writes[0]["payload"]["total_bytes"] == 3
        if name in ("fail", "cancel"):
            received = writes[0]["received_ns"]
            assert w.finishing[name] <= returned[name]
            assert 0 <= received - w.finishing[name] <= 500_000_000
    for i in range(3):
        assert len(matches(w, f"repeat{i}", f"repeat{i}", 1)) == 1
    assert not any(e["payload"].get("filepath", "").startswith("outside") for e in w.h.events)
    w.check("FT-11-001..004")
    denied_events = matches(w, "denied", "private", 1)
    assert len(denied_events) == 1 and denied_events[0]["payload"]["syscall_errno"] == errno.EACCES
    w.check("FT-01-009")
    writes = [(e["payload"]["filepath"], e["payload"]["total_bytes"])
              for e in w.events("fds") if e["event_type"] == 2]
    assert sorted(writes) == [("stderr", 4), ("stdout", 3)], writes
    w.check("FT-02-010")
    actual = [e["payload"] for e in matches(w, "tasks", "shared", 2)]
    assert len(tasks) == len(actual) == 2
    assert {int(p["agentsight_task_id"], 16): (p["count"], p["total_bytes"]) for p in actual} == tasks, actual
    w.check("FT-04-004")


async def context(w):
    from unittest.mock import patch
    from openjiuwen.extensions.observability.setup import get_observability_runtime
    from opentelemetry.sdk.trace.sampling import Decision, SamplingResult

    tracer = get_observability_runtime()._callback_handler._tracer()
    for fault in ("unsampled", "invalid", "rejected"):
        probes = []
        async def inner():
            span = get_current_tool_span()
            c = span.get_span_context()
            probes.append(ident(span))
            w.note("inner", fault=fault, trace_id=probes[-1][0], tool_span_id=probes[-1][1],
                   valid=c.is_valid, sampled=c.trace_flags.sampled)
            assert c.is_valid == (fault != "invalid")
            assert c.trace_flags.sampled == (fault != "unsampled")
            assert w.processor._current() is None
            write("inner-" + fault)
            return "ok"

        async def outer():
            write("before-" + fault)
            nested = tool("inner_" + fault, inner)
            if fault == "unsampled":
                injection = patch.object(tracer.sampler, "should_sample",
                                         return_value=SamplingResult(Decision.RECORD_ONLY))
            elif fault == "invalid":
                injection = patch.object(tracer.id_generator, "generate_span_id", return_value=0)
            else:
                # Returning failure *inside* native bind would already have run the uprobe.
                injection = patch.object(w.processor._marker, "bind", return_value=-errno.EIO)
            with injection as injected:
                assert await nested.invoke({}) == "ok"
                assert injected.call_count == 1
            assert w.processor._current()
            write("after-" + fault)
            return "ok"

        await w.invoke(fault, outer)
        assert len(probes) == 1 and probes[0][0] == w.oracles[fault][0]
        assert probes[0][1] != w.oracles[fault][1]
        assert Path("inner-" + fault).read_bytes() == b"abc"
        w.note("injected", fault=fault, calls=1, outer=w.oracles[fault])

    os.mkfifo("fifo")
    keeper = os.open("fifo", os.O_RDWR | os.O_NONBLOCK)
    entered = threading.Event()
    release_task = asyncio.Event()
    pending = []
    bounds = {}

    def blocked():
        fd = os.open("fifo", os.O_RDONLY)
        try:
            bounds["tid"] = threading.get_native_id()
            bounds["fd"] = fd
            bounds["entered"] = clock()
            entered.set()
            assert os.read(fd, 4) == b"late"
            bounds["complete"] = clock()
            write("late-thread")
        finally:
            os.close(fd)

    async def background():
        await asyncio.wait_for(release_task.wait(), 10)
        write("late-task")

    async def delayed():
        write("early")
        pending.extend([asyncio.create_task(background()), asyncio.create_task(asyncio.to_thread(blocked))])
        for _ in range(300):
            if entered.is_set():
                state = Path(f"/proc/self/task/{bounds['tid']}/syscall").read_text().split()
                if len(state) >= 2 and state[0] != "-1" and int(state[1], 0) == bounds["fd"]:
                    bounds["blocked"] = clock()
                    bounds["syscall"] = state[0]
                    break
            await asyncio.sleep(.005)
        assert "blocked" in bounds
        bounds["finishing"] = clock()
        raise asyncio.CancelledError

    try:
        bounds["ended"] = await w.invoke("delayed", delayed, raises=asyncio.CancelledError)
        assert not pending[1].done()
        await asyncio.sleep(.55)
        w.h.cmd("stats")
    finally:
        release_task.set()
        bounds["release"] = clock()
        try:
            assert os.write(keeper, b"late") == 4
            if pending:
                await asyncio.wait_for(asyncio.gather(*pending), 5)
        finally:
            os.close(keeper)
            w.note("fifo", **bounds)
    assert all(Path(p).read_bytes() == b"abc" for p in ("late-thread", "late-task"))
    await asyncio.sleep(.6)
    w.h.stop()
    for n, fault in enumerate(("unsampled", "invalid", "rejected"), 6):
        for prefix in ("before-", "after-"):
            for kind in (1, 2):
                assert len(matches(w, fault, prefix + fault, kind)) == 1
        assert not any(e["payload"].get("filepath") == "inner-" + fault for e in w.h.events)
        w.check(f"FT-05-{n:03}")
    early, = matches(w, "delayed", "early", 2)
    read, = matches(w, "delayed", "fifo", 9)
    r = read["payload"]
    assert bounds["entered"] <= r["timestamp"] <= bounds["finishing"] < bounds["ended"]
    assert bounds["ended"] < bounds["release"] <= r["last_timestamp_ns"] <= bounds["complete"]
    assert r["tid"] == bounds["tid"] and r["total_bytes"] == 4 and r["count"] == 1
    assert read["duration_ns"] == r["last_timestamp_ns"] - r["timestamp"]
    assert 0 <= early["received_ns"] - bounds["finishing"] <= 500_000_000
    assert 0 <= read["received_ns"] - r["last_timestamp_ns"] <= 500_000_000
    w.check("FT-05-009")
    assert not any(e["payload"].get("filepath") in ("late-thread", "late-task") for e in w.h.events)
    w.check("FT-05-010")

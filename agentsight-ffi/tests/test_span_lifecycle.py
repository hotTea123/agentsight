"""Real LocalFunction + marker + eBPF lifecycle regression. No external exporter.

Run on an isolated Linux host with the same Jiuwen dependencies as test_live.py.
--capture is the executable built from capture.c. It must see this worker's PID
and marker inode. Only use non-sensitive test arguments.
"""
import argparse
import asyncio
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from test_live import save, wait_until


async def exercise(args):
    from agentarts_instrumentation.openjiuwen.agentsight import AgentSightSpanProcessor
    from jiuwenswarm.agents.harness.agent_observability import (
        close_agent_run_span, open_agent_run_span, shutdown_agent_observability,
        sync_agent_observability,
    )
    from openjiuwen.core.foundation.tool import LocalFunction, ToolCard
    from openjiuwen.extensions.observability.config import ObservabilityConfig
    from openjiuwen.extensions.observability.setup import force_flush_provider, init_observability
    from openjiuwen.extensions.observability.span_context import get_current_tool_span
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    processor = AgentSightSpanProcessor(str(args.marker), resource_id="")
    assert processor.available
    exporter = InMemorySpanExporter()
    init_observability(ObservabilityConfig(service_name="span-lifecycle", backend="otlp"),
                       span_exporter_override=exporter, additional_span_processors=(processor,))
    sync_agent_observability()
    root = open_agent_run_span(session_id="lifecycle", mode="agent")
    assert root is not None and root.is_recording()
    tools, exit_bounds, expected_argv = {}, {}, {}
    clock = time.monotonic_ns

    async def invoke(label, body):
        async def call():
            c = get_current_tool_span().get_span_context()
            tools[label] = dict(trace=f"{c.trace_id:032x}", parent=f"{c.span_id:016x}")
            try:
                return await body()
            finally:
                # Earlier than unbind, so this gives a conservative latency bound.
                tools[label]["finishing"] = clock()
        tool = LocalFunction(ToolCard(id=label, name=label, description="lifecycle check"), call)
        return await tool.invoke({})

    async def short(mode):
        with open(mode, "wb", buffering=0) as f:
            f.write(b"first")
            try:
                raise ValueError("handled")
            except ValueError:
                f.write(b"again")
        if mode == "error":
            raise RuntimeError("expected failure")
        if mode == "cancel":
            asyncio.current_task().cancel()
            await asyncio.sleep(0)
        if mode == "timeout":
            await asyncio.sleep(10)
        return "ok"

    async def isolation():
        written, exited = asyncio.Event(), asyncio.Event()

        async def sibling():
            with open("sibling", "wb", buffering=0) as f:
                f.write(b"1")
                written.set()
                await exited.wait()
                await asyncio.sleep(.12)
                f.write(b"23")
            return "ok"

        async def parent():
            await written.wait()
            with open("parent", "wb", buffering=0) as f:
                f.write(b"abc")
                pid = os.fork()
                if pid == 0:
                    with open("fork-only", "wb", buffering=0) as child:
                        child.write(b"xyz")
                    os._exit(0)
                assert os.waitpid(pid, 0) == (pid, 0)
                exit_bounds["fork"] = clock()
                exited.set()
                await asyncio.sleep(.12)
                f.write(b"de")
            return "ok"

        await asyncio.gather(invoke("sibling", sibling), invoke("parent", parent))

    async def commands():
        Path("denied").write_text("non-executable")
        Path("denied").chmod(0o600)
        for name, reason in (("missing", errno.ENOENT), ("denied", errno.EACCES)):
            path = str(Path(name).absolute())
            try:
                subprocess.run([path, "two words", "中文"], check=True)
            except OSError as error:
                assert error.errno == reason
            else:
                raise AssertionError(name)
        for size in (254, 255, 256, 257, 512):
            # Includes both NULs. Add a trailing empty argument at exact fit.
            argv = ["x" * (size - 2), ""]
            proc = subprocess.Popen(argv, executable="/bin/true", env={"SENTINEL": "not-in-argv"})
            assert proc.wait(timeout=5) == 0
            expected_argv[proc.pid] = (" ".join(argv)[:255], size > 256)
        for arg in ('short 中文 " \\\n', "a" * 254 + "中", "b" * 255, "c" * 256):
            proc = subprocess.Popen([arg], executable="/bin/true", env={"SENTINEL": "not-in-argv"})
            assert proc.wait(timeout=5) == 0
            expected_argv[proc.pid] = (arg.encode()[:255].decode(errors="ignore"), len(arg.encode()) > 255)
        script = """import os,time
time.sleep(1)
try: os.execv('/missing-segment-42', ['missing'])
except FileNotFoundError: pass
time.sleep(1)
os.execv('/bin/sleep', ['sleep','3'])
"""
        proc = subprocess.Popen([sys.executable, "-S", "-c", script])
        assert proc.wait(timeout=12) == 0
        exit_bounds["segments"] = proc.pid
        return "ok"

    async def exec_variants():
        # execveat via fexecve on Linux. A child must never replace this worker.
        variants = {}
        for path in ("denied", "/bin/false"):
            fd = os.open(path, os.O_RDONLY)
            try:
                pid = os.fork()
                if pid == 0:
                    try:
                        os.execve(fd, ["by-fd"], {})
                    except OSError as exc:
                        os._exit(exc.errno)
                variants[pid] = errno.EACCES if path == "denied" else 0
                assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == (errno.EACCES if path == "denied" else 1)
            finally:
                os.close(fd)
        exit_bounds["fd_exec"] = variants
        pids = []
        for _ in range(12):
            proc = subprocess.Popen([sys.executable, "-S", "-c",
                "import os,threading,time; "
                "[threading.Thread(target=time.sleep,args=(3,)).start() for _ in range(8)]; os._exit(9)"])
            assert proc.wait(timeout=6) == 9
            pids.append(proc.pid)
        exit_bounds["threaded"] = pids
        proc = subprocess.Popen([sys.executable, "-S", "-c",
            "import os,threading; threading.Thread(target=os.execv,args=('/bin/true',['true'])).start()"])
        assert proc.wait(timeout=6) == 0
        exit_bounds["nonleader"] = proc.pid
        return "ok"

    async def tree():
        Path("leaf").write_bytes(b"abc")
        leaf = "import os; assert os.read(os.open('leaf',0),3)==b'abc'"
        middle = "import subprocess,sys; subprocess.run([sys.executable,'-S','-c',sys.argv[1]],check=True)"
        proc = subprocess.Popen(["/bin/sh", "-c", '"$1" -S -c "$2" "$3"; exit $?', "sh",
                                 sys.executable, middle, leaf])
        assert proc.wait(timeout=10) == 0
        exit_bounds["tree"] = proc.pid
        return "ok"

    async def delayed():
        nonlocal child
        child = subprocess.Popen([sys.executable, "-S", "-c", """
import os,time
fd=os.open('fifo', os.O_RDONLY)
print('ready',flush=True)
assert os.read(fd,4)==b'late'
os.write(os.open('after',os.O_CREAT|os.O_WRONLY,0o600),b'bad')
time.sleep(.7)
os.execv('/bin/sh',['sh','-c','printf later > later'])
"""], stdout=subprocess.PIPE)
        assert await asyncio.wait_for(asyncio.to_thread(child.stdout.readline), 5) == b"ready\n"
        await asyncio.sleep(.1)
        return "ok"

    async def periodic():
        with open("periodic", "wb", buffering=0) as f:
            for _ in range(24):
                f.write(b"xy")
                await asyncio.sleep(.5)
        return "ok"

    child = None
    cfg = args.workdir / "capture-config.json"
    save(cfg, dict(discovery_interval_ms=100, events={"AGENTSIGHT_SELECT_" + k: [] for k in
                                                      ("FILE_READ", "FILE_WRITE", "PROCESS_EXEC")}))
    log = args.workdir / "capture.jsonl"
    try:
        with log.open("w") as out:
            host = subprocess.Popen([args.capture, cfg], stdin=subprocess.PIPE, stdout=out)
            try:
                def ready():
                    text = log.read_text()
                    assert "DIAGNOSTIC" not in text, text[-512:]
                    return "READY" in text
                wait_until(ready, [host])
                await isolation()
                for mode, failure in (("normal", None), ("error", RuntimeError),
                                      ("timeout", TimeoutError), ("cancel", asyncio.CancelledError)):
                    try:
                        await asyncio.wait_for(invoke(mode, lambda: short(mode)), .1 if mode == "timeout" else 3)
                    except (RuntimeError, TimeoutError, asyncio.CancelledError) as exc:
                        assert failure is not None and isinstance(exc, failure), (mode, exc)
                    else:
                        assert failure is None
                os.mkfifo("fifo")
                fd = os.open("fifo", os.O_RDWR)
                try:
                    await invoke("delayed", delayed)
                    await asyncio.sleep(.1)
                    exit_bounds["release"] = clock()
                    os.write(fd, b"late")
                    assert child.wait(timeout=5) == 0
                    assert Path("after").read_bytes() == b"bad" and Path("later").read_bytes() == b"later"
                finally:
                    os.close(fd)
                    if child and child.poll() is None:
                        child.kill()
                        child.wait()
                await invoke("tree", tree)
                await invoke("commands", commands)
                await invoke("variants", exec_variants)
                await invoke("periodic", periodic)
                await asyncio.sleep(.6)
            finally:
                host.communicate(input=b"q", timeout=30)
                assert host.returncode == 0
    finally:
        close_agent_run_span(root, session_id="lifecycle", output="done")
        force_flush_provider()
        shutdown_agent_observability()
    formal = {(f"{s.context.trace_id:032x}", f"{s.context.span_id:016x}")
              for s in exporter.get_finished_spans() if s.name.startswith(("tool.", "execute_tool "))}
    assert formal == {(t["trace"], t["parent"]) for t in tools.values()}
    save(Path("oracle.json"), dict(tools=tools, bounds=exit_bounds, argv=expected_argv))
    verify(log, tools, exit_bounds, expected_argv)


def verify(log, tools, bounds, expected_argv):
    rows = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
    stats = rows[-1]["stats"]
    assert all(stats[k] == 0 for k in ("dropped", "invalid", "backend_errors", "kernel_ring_dropped",
                                       "aggregate_overflow")), stats
    records = [r for r in rows if "payload" in r]
    assert len(records) == stats["delivered"] == stats["enqueued"]
    by_id = {(v["trace"], v["parent"]): k for k, v in tools.items()}
    groups = {name: [] for name in tools}
    for r in records:
        assert r["resource_id"] is None and r["resource_type"] == "agent"
        p = r["payload"]
        assert r["timestamp_ns"] == p["timestamp"] and r["duration_ns"] == p["duration_ns"] > 0, r
        assert p["agentsight_trace_id"] == r["trace_id"] and p["agentsight_parent_span_id"] == r["parent_span_id"]
        p["received"] = r["received_ns"]
        groups[by_id[r["trace_id"], r["parent_span_id"]]].append(p)
    latencies = {}

    def within(label, event, start):
        delta = event["received"] - start
        assert 0 <= delta <= 500_000_000, (label, delta, event)
        latencies[label] = delta / 1e6

    def writes(label, path):
        return [e for e in groups[label] if e["event"] == "FILE_WRITE" and e["filepath"] == path]

    for name in ("normal", "cancel", "timeout", "error", "sibling", "parent"):
        event, = writes(name, name)
        assert (event["count"], event["total_bytes"]) == (2, {"parent": 5, "sibling": 3}.get(name, 10))
        within(name, event, tools[name]["finishing"])
    fork, = writes("parent", "fork-only")
    assert fork["total_bytes"] == 3 and fork["received"] < tools["parent"]["finishing"]
    assert fork["received"] - bounds["fork"] < 500_000_000
    assert not any(p["event"] == "EXEC" for p in groups["parent"])

    delayed = groups["delayed"]
    fifo, = [e for e in delayed if e.get("filepath") == "fifo"]
    assert fifo["timestamp"] < tools["delayed"]["finishing"] < bounds["release"] <= fifo["last_timestamp_ns"]
    within("late_read", fifo, fifo["last_timestamp_ns"])
    assert fifo["total_bytes"] == 4 and fifo["count"] == 1
    assert not any(p.get("filepath") in ("after", "later") for p in delayed)
    original, = [e for e in delayed if e["event"] == "EXEC"]
    assert original["filename"] == sys.executable and original["duration_ns"] >= 800_000_000
    within("late_exec", original, original["timestamp"] + original["duration_ns"])

    chain = [e for e in groups["tree"] if e["event"] == "EXEC"]
    assert len(chain) == 3
    pid = os.getpid()
    for path in ("/bin/sh", sys.executable, sys.executable):
        item, = [e for e in chain if e["ppid"] == pid]
        assert item["filename"] == path and item["outcome"] == "success"
        pid = item["pid"]
    leaf, = [p for p in groups["tree"] if p["event"] == "FILE_READ" and p["filepath"] == "leaf"]
    assert leaf["pid"] == pid and leaf["total_bytes"] == 3

    commands = [e for e in groups["commands"] if e["event"] == "EXEC"]
    assert len(commands) == len(expected_argv) + 5, commands
    for name, error in (("missing", errno.ENOENT), ("denied", errno.EACCES)):
        item, = [e for e in commands if e["filename"] == str(Path(name).absolute())]
        assert item["syscall_errno"] == error and item["syscall_return"] == -error and item["outcome"] == "error"
        assert item["full_command"].endswith("two words 中文") and not item["command_truncated"]
    for pid, expected in expected_argv.items():
        item, = [e for e in commands if e["pid"] == pid]
        assert (item["full_command"], item["command_truncated"]) == expected, item
    first, failure, second = sorted((e for e in commands if e["pid"] == bounds["segments"]),
                                    key=lambda e: e["timestamp"])
    assert [e["syscall_errno"] for e in (first, failure, second)] == [0, errno.ENOENT, 0]
    assert first["timestamp"] + first["duration_ns"] == second["timestamp"]
    assert failure["timestamp"] + failure["duration_ns"] < second["timestamp"]
    assert first["duration_ns"] >= 2_000_000_000 and second["duration_ns"] >= 3_000_000_000
    within("exit", second, second["timestamp"] + second["duration_ns"])
    variants = [e for e in groups["variants"] if e["event"] == "EXEC"]
    assert len(variants) == len(bounds["threaded"]) + 4
    for pid, error in bounds["fd_exec"].items():
        item, = [e for e in variants if e["pid"] == pid]
        assert item["syscall_name"] == "execveat" and item["syscall_errno"] == error, item
        assert item["outcome"] == ("error" if error else "success")
        assert item["dirfd"] >= 0 and item["flags"] & 0x1000  # AT_EMPTY_PATH
    for pid in bounds["threaded"]:
        item, = [e for e in variants if e["pid"] == pid]
        assert item["outcome"] == "success" and item["syscall_return"] == 0
    a, b = sorted((e for e in variants if e["pid"] == bounds["nonleader"]), key=lambda e: e["timestamp"])
    assert b["tid"] != b["pid"] and b["filename"] == "/bin/true"
    assert a["timestamp"] + a["duration_ns"] == b["timestamp"]
    batches = writes("periodic", "periodic")
    assert len(batches) >= 3 and sum(p["count"] for p in batches) == 24 and sum(p["total_bytes"] for p in batches) == 48
    result = dict(tools=len(tools), stats=stats, delivery_ms=latencies, batches=len(batches),
                  segments_ns=[p["duration_ns"] for p in (first, failure, second)])
    save(Path("verification.json"), result)
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for option in ("workdir", "capture", "marker"):
        parser.add_argument("--" + option, type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    args.workdir.mkdir(parents=True, exist_ok=False)
    os.chdir(args.workdir)
    Path("config").mkdir()
    save(Path("config/config.yaml"), {"observability": {"enabled": True, "service_name": "span-lifecycle"}})
    os.environ.update(JIUWENSWARM_CONFIG_DIR=str(args.workdir / "config"),
                      JIUWENSWARM_DATA_DIR=str(args.workdir), agentarts_agentops_otel_agent_apm_enable="off",
                      agentsight_tool_enhancement_enabled="false")
    asyncio.run(exercise(args))

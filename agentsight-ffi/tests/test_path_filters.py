"""Compare empty, recommended and custom per-event rules on one real Jiuwen worker."""
import argparse
import asyncio
from collections import Counter
import json
import os
from pathlib import Path
import subprocess

from test_live import save, wait_until


RETAINED_FILES = ("fixture.pyc", "runner.log", "work.tmp", ".cache/data", "env/pyvenv.cfg.bak")
FILTERED_FILES = ("pkg/__pycache__/fixture.pyc", "env/site-packages/pkg/a.py",
                  "env/dist-packages/pkg/b.py", "env/pyvenv.cfg")
SYSTEM_DIRS = ("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/", "/usr/share/locale/")
SYSTEM_FILES = ("/etc/ld.so.cache", "/etc/localtime", "/etc/timezone", "/etc/locale.conf",
                "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random")
CPU_ONLINE = "/sys/devices/system/cpu/online"
CPU_POSSIBLE = "/sys/devices/system/cpu/possible"


async def operations():
    # Use identical raw paths in each run, including a missing file and two cross-directory moves.
    for name in RETAINED_FILES + FILTERED_FILES:
        with open(name, "rb", buffering=0) as f:
            assert f.read(4) == b"data"
    # Exercise both OPEN and READ on the exact sysfs path and a sibling.
    for name in (CPU_ONLINE, CPU_POSSIBLE):
        with open(name, "rb", buffering=0) as f:
            assert f.read(1)
    # Check OPEN without reading device data. Missing system paths also exercise failed opens.
    for name in SYSTEM_DIRS + SYSTEM_FILES:
        try:
            os.close(os.open(name, os.O_PATH))
        except FileNotFoundError:
            pass
    for directory in ("drop", "keep"):
        os.mkdir(directory)
        with open(f"{directory}/a", "w+b", buffering=0) as f:
            assert f.write(b"data") == 4
            f.seek(0)
            assert f.read(4) == b"data"
        try:
            os.open(f"{directory}/absent", os.O_RDONLY)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("unexpected file")
        os.rename(f"{directory}/a", f"{directory}/b")
    os.rename("drop/b", "keep/moved")
    os.rename("keep/moved", "drop/c")
    os.remove("drop/c")
    os.remove("keep/b")
    for directory in ("drop", "keep"):
        os.rmdir(directory)
    subprocess.run(["/bin/sh", "-c", "printf child > child.out", "drop/test.sh"], check=True)
    subprocess.run(["/bin/true"], check=True)
    try:
        subprocess.run(["./missing-exec"], check=True)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("unexpected executable")
    return "ok"


def verify(events, label):
    custom = label == "custom"

    def paths(kind):
        return Counter(e["filepath"] for e in events if e["event"] == kind)

    for kind in ("FILE_OPEN", "FILE_READ"):
        actual = paths(kind)
        assert (CPU_ONLINE in actual) == (label != "noise"), (kind, label, actual)
        assert CPU_POSSIBLE in actual, (kind, label, actual)
        for name in RETAINED_FILES:
            assert actual[name] == 1, (kind, label, name, actual)
        for name in FILTERED_FILES:
            assert actual[name] == int(label != "noise"), (kind, label, name, actual)
        if label == "noise":
            for name in actual:
                assert not name.startswith(SYSTEM_DIRS) and name not in SYSTEM_FILES, (kind, name)
        elif kind == "FILE_OPEN":
            for name in SYSTEM_DIRS + SYSTEM_FILES:
                assert actual[name] >= 1, (kind, label, name, actual)
    # The SDK may also create its own log directory while a tool is active.
    for kind in ("DIR_CREATE", "DIR_DELETE"):
        actual = paths(kind)
        assert actual["drop"] == int(not custom) and actual["keep"] == 1, (kind, actual)
    for kind in ("FILE_OPEN", "FILE_READ", "FILE_WRITE", "FILE_TRUNCATE"):
        actual = paths(kind)
        assert actual["keep/a"] == 1, (kind, actual)
        assert actual["drop/a"] == (0 if custom else 1), (kind, actual)
    for name in ("drop/absent", "keep/absent"):
        failed = [p["syscall_errno"] for p in events if p["event"] == "FILE_OPEN" and p["filepath"] == name]
        assert failed == ([] if custom and name.startswith("drop/") else [2])
    deleted = paths("FILE_DELETE")
    assert deleted["drop/c"] == int(not custom) and deleted["keep/b"] == 1
    renames = [(e["source_path"], e["destination_path"]) for e in events if e["event"] == "FILE_RENAME"]
    assert renames == ([] if custom else [("drop/a", "drop/b")]) + [
        ("keep/a", "keep/b"), ("drop/b", "keep/moved"), ("keep/moved", "drop/c")]
    execs = [(e["filename"], e["syscall_errno"]) for e in events if e["event"] == "EXEC"]
    assert execs == [("/bin/sh", 0)] + ([] if custom else [("/bin/true", 0), ("./missing-exec", 2)])
    # Filtering an OPEN must not disable FD tracking, truncate evidence or child propagation.
    assert paths("FILE_OPEN")["child.out"] == int(not custom)
    assert paths("FILE_WRITE")["child.out"] == paths("FILE_TRUNCATE")["child.out"] == 1


async def exercise(args):
    from agentarts_instrumentation.openjiuwen.agentsight import AgentSightSpanProcessor
    from jiuwenswarm.agents.harness.agent_observability import (
        close_agent_run_span, open_agent_run_span, shutdown_agent_observability, sync_agent_observability,
    )
    from openjiuwen.core.foundation.tool import LocalFunction, ToolCard
    from openjiuwen.extensions.observability.config import ObservabilityConfig
    from openjiuwen.extensions.observability.setup import init_observability, force_flush_provider
    from openjiuwen.extensions.observability.span_context import get_current_tool_span
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    resource_id = 'worker-"甲"'
    processor = AgentSightSpanProcessor(str(args.marker), resource_id=resource_id, resource_type="workflow")
    assert processor.available
    exporter = InMemorySpanExporter()
    init_observability(ObservabilityConfig(service_name="filter-check", backend="otlp"),
                       span_exporter_override=exporter, additional_span_processors=(processor,))
    sync_agent_observability()
    root = open_agent_run_span(session_id="filters", mode="agent")
    assert root is not None and root.is_recording()
    example = Path(__file__).resolve().parents[1] / "examples/go/config-noise-reduction.json"
    noise = json.loads(example.read_text())["events"]
    open_rules = noise["AGENTSIGHT_SELECT_FILE_OPEN"]
    assert len(open_rules) == len(set(open_rules)) == 18
    assert CPU_ONLINE in open_rules
    assert noise["AGENTSIGHT_SELECT_FILE_READ"] == open_rules
    assert len(noise) == 9 and sum(bool(rules) for rules in noise.values()) == 2
    empty = {key: [] for key in noise}
    custom = {key: ["drop/"] for key in noise}
    custom["AGENTSIGHT_SELECT_FILE_OPEN"].append("child.out")
    custom["AGENTSIGHT_SELECT_PROCESS_EXEC"] = ["/bin/true", "./missing-exec", "**/*.sh"]
    results, ids = {}, set()

    async def body():
        ctx = get_current_tool_span().get_span_context()
        ids.add((f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"))
        return await operations()

    tool = LocalFunction(ToolCard(id="filters", name="filters", description="path checks"), body)
    for name in RETAINED_FILES + FILTERED_FILES:
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"data")
    try:
        for label, rules in (("empty", empty), ("noise", noise), ("custom", custom)):
            cfg, log = Path(f"{label}.json"), Path(f"{label}.jsonl")
            save(cfg, dict(events=rules, discovery_interval_ms=100))
            with log.open("w") as out:
                host = subprocess.Popen([args.capture, cfg.resolve()], stdin=subprocess.PIPE, stdout=out)
                before = ids.copy()
                try:
                    wait_until(lambda: "READY" in log.read_text(), [host])
                    assert await tool.invoke({}) == "ok"
                finally:
                    host.communicate(input=b"q", timeout=30)
                    assert host.returncode == 0
            identity, = ids - before
            rows = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
            stats = rows[-1]["stats"]
            data = [r for r in rows if "payload" in r]
            assert len(data) == stats["enqueued"] == stats["delivered"]
            assert not any(stats[k] for k in ("invalid", "dropped", "backend_errors", "kernel_ring_dropped", "aggregate_overflow"))
            assert all((r["trace_id"], r["parent_span_id"]) == identity for r in data)
            assert all((r["resource_id"], r["resource_type"]) == (resource_id, "workflow") for r in data)
            events = [r["payload"] for r in data]
            assert all(not {"resource_id", "resource_type", "gen_ai.resource.id", "gen_ai.resource.type"} & p.keys()
                       for p in events)
            verify(events, label)
            child = Counter(p["event"] for p in events if p["agentsight_correlation_source"] == "process")
            results[label] = dict(types=Counter(p["event"] for p in events), child=child, stats=stats)
    finally:
        close_agent_run_span(root, session_id="filters", output="done")
        force_flush_provider()
        shutdown_agent_observability()
    formal = {(f"{s.context.trace_id:032x}", f"{s.context.span_id:016x}")
              for s in exporter.get_finished_spans() if s.name.startswith(("tool.", "execute_tool "))}
    assert formal == ids and len(ids) == 3
    assert results["custom"]["stats"]["filtered"] >= 12
    save(Path("verification.json"), results)
    print(json.dumps(results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for option in ("workdir", "capture", "marker"):
        parser.add_argument("--" + option, type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    args.workdir.mkdir(parents=True, exist_ok=False)
    os.chdir(args.workdir)
    Path("config").mkdir()
    save(Path("config/config.yaml"), {"observability": {"enabled": True, "service_name": "filter-check"}})
    os.environ.update(JIUWENSWARM_CONFIG_DIR=str(args.workdir / "config"),
                      JIUWENSWARM_DATA_DIR=str(args.workdir), agentarts_agentops_otel_agent_apm_enable="off",
                      agentsight_tool_enhancement_enabled="false")
    asyncio.run(exercise(args))

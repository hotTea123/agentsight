"""One isolated Worker, one real tool chain, one control handle per suite."""
import asyncio
import json
import logging
import os
from pathlib import Path
import threading
import time

from agentarts_instrumentation.openjiuwen import _execution, agentsight
from jiuwenswarm.agents.harness.agent_observability import (
    close_agent_run_span, open_agent_run_span, shutdown_agent_observability, sync_agent_observability,
)
from openjiuwen.core.foundation.tool import LocalFunction, ToolCard
from openjiuwen.extensions.observability.config import ObservabilityConfig
from openjiuwen.extensions.observability.setup import init_observability, shutdown_observability
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from host import digest, save

NAMES = ("FILE_OPEN", "FILE_WRITE", "FILE_RENAME", "PROCESS_EXEC", "FILE_DELETE",
         "DIR_CREATE", "DIR_DELETE", "FILE_TRUNCATE", "FILE_READ")
ALL = tuple(range(1, 10))
clock = time.monotonic_ns


def selected(kinds, rules=None):
    return {"AGENTSIGHT_SELECT_" + NAMES[k - 1]: (rules or {}).get(k, []) for k in kinds}


def tool(name, body):
    return LocalFunction(ToolCard(id=name, name=name, description="isolated acceptance fixture"), body)


def touch(name):
    os.close(os.open(name, os.O_CREAT | os.O_WRONLY, 0o600))


def write(name, data=b"abc"):
    with open(name, "wb", buffering=0) as f:
        assert f.write(data) == len(data)


def ident(span):
    c = span.get_span_context()
    return f"{c.trace_id:032x}", f"{c.span_id:016x}"


class Worker:
    def __init__(self, h, args):
        self.h, self.args = h, args
        self.log = (h.out / "tools.jsonl").open("x", buffering=1)
        self.pending = []
        self.finishing = {}
        self.exporter = InMemorySpanExporter()
        self.processor = None
        self.oracles = {}
        self.assertions = []
        self.pre_fd = os.open("before-attach", os.O_CREAT | os.O_RDWR, 0o600)
        self.a = tool("preinstalled", self.preexisting)
        self.note("created", instance=id(self.a), fd=self.pre_fd, before_install=True)

    def note(self, action, **details):
        self.pending.append(json.dumps(dict(action=action, mono_ns=clock(), **details)) + "\n")

    def flush(self):
        self.log.writelines(self.pending)
        self.pending.clear()

    async def preexisting(self):
        path, mode = self.pre_args
        await asyncio.sleep(0)
        if mode == "open":
            touch(path)
        else:
            write(path)
        self.finishing[path] = clock()
        if mode == "fail":
            raise ValueError("expected fixture error")
        if mode == "cancel":
            raise asyncio.CancelledError
        return "ok"

    def start(self, kinds=ALL, rules=None, **opts):
        path = self.h.configure(selected(kinds, rules), **opts)
        self.h.cmd("start")
        self.h.ready()
        return path

    async def invoke(self, label, body=None, *, instance=None, raises=None, inputs=None):
        assert label not in self.oracles
        current = instance or tool(label, body)
        offset = len(self.exporter.get_finished_spans())
        begin = clock()
        self.note("begin", label=label, instance=id(current), pid=os.getpid(), tid=threading.get_native_id())
        self.flush()
        try:
            result = await current.invoke(inputs if inputs is not None else {})
        except (ValueError, asyncio.CancelledError) as exc:
            if not raises or not isinstance(exc, raises):
                raise
            result = type(exc).__name__
        else:
            if inputs is not None:
                assert result.success, label
                if label.startswith("read"):
                    assert "oldaaa" in str(result.data)
                result = "ok"
            assert raises is None and result in (None, "ok"), result
        end = clock()
        spans = self.exporter.get_finished_spans()[offset:]
        matches = [s for s in spans if s.name in ("execute_tool " + current.card.name, "tool." + current.card.name)]
        assert len(matches) == 1, [s.name for s in spans]
        span = matches[0]
        key = ident(span)
        assert span.parent and span.parent.span_id == self.root.context.span_id
        assert key[0] == ident(self.root)[0] and key not in self.oracles.values()
        assert span.context.is_valid and span.context.trace_flags.sampled
        self.oracles[label] = key
        self.note("end", label=label, begin_ns=begin, end_ns=end, result=result, name=span.name,
                  trace_id=key[0], tool_span_id=key[1], root_span_id=ident(self.root)[1],
                  trace_flags=int(span.context.trace_flags), span_start_unix_ns=span.start_time,
                  span_end_unix_ns=span.end_time, body_finishing_ns=self.finishing.get(label))
        self.flush()
        if self.processor:
            assert not self.processor._live
        return end

    def events(self, label):
        return [e for e in self.h.events if (e["trace_id"], e["parent_span_id"]) == self.oracles[label]]

    def check(self, label):
        self.assertions.append(label)
        self.note("checked", label=label)
        print("checked", label, flush=True)

    async def perform(self):
        logging.disable(logging.INFO)
        self.h.configure(selected(ALL))
        self.h.cmd("start")
        self.h.wait(lambda s: s["target_state"] == 1)
        if self.args.suite != "off":
            self.processor = agentsight.AgentSightSpanProcessor(
                str(self.args.marker), resource_id="fixture-r3", resource_type="workflow")
            assert self.processor.available
            self.note("installed", instance=id(self.a), probe=str(_execution.__file__),
                      probe_sha256=digest(_execution.__file__))
        init_observability(ObservabilityConfig(service_name="supplement", backend="otlp"),
                           span_exporter_override=self.exporter,
                           additional_span_processors=(self.processor,) if self.processor else ())
        sync_agent_observability()
        self.root = open_agent_run_span(session_id="supplement", mode="agent")
        assert self.root and self.root.is_recording()
        try:
            if self.processor:
                self.h.ready()
            if self.args.suite in ("context", "lifecycle"):
                import lifecycle
                await getattr(lifecycle, self.args.suite)(self)
            elif self.args.suite == "d002":
                from d002 import regression
                await regression(self)
            elif self.args.suite == "off":
                async def body():
                    write("off")
                self.h.wait(lambda s: s["discovery_scans"] >= 2 and s["target_state"] == 1)
                await self.invoke("off", body)
                assert self.h.cmd("stats")["target_state"] == 1
                self.h.stop()
                await self.invoke("both_off", body)
                assert not self.h.events and Path("off").read_bytes() == b"abc"
                self.check("FT-07-020")
            else:
                from matrix import exercise
                await exercise(self)
            self.h.stop()
            for e in self.h.events:
                p = e["payload"]
                assert e["schema_version"] == 3 and e["trace_flags"] & 1
                assert (e["trace_id"], e["parent_span_id"]) in self.oracles.values(), e
                assert (e["resource_id"], e["resource_type"]) == ("fixture-r3", "workflow")
                assert e["pid"] == p["pid"] and e["tid"] == p["tid"]
                assert e["trace_id"] == p["agentsight_trace_id"]
                assert e["parent_span_id"] == p["agentsight_parent_span_id"]
                assert e["trace_flags"] == p["agentsight_trace_flags"]
            save(self.h.out / "checks.json", dict(checked=self.assertions, tools=self.oracles,
                                                   event_count=len(self.h.events)))
        finally:
            close_agent_run_span(self.root, session_id="supplement", output="done")
            shutdown_agent_observability()
            shutdown_observability()
            if self.processor:
                self.processor.shutdown()


def run(host, args):
    worker = Worker(host, args)
    try:
        asyncio.run(worker.perform())
    finally:
        os.close(worker.pre_fd)
        worker.flush()
        worker.log.close()

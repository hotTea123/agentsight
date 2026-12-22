"""Isolated negative controls compiled from the reviewed marker source."""
import asyncio
import logging
import os
from pathlib import Path
import shutil
import subprocess
import threading

from host import digest, save


def run(args, host=None):
    from agentarts_instrumentation.openjiuwen import agentsight
    from openjiuwen.core.foundation.tool import LocalFunction, ToolCard
    from openjiuwen.extensions.observability.config import ObservabilityConfig
    from openjiuwen.extensions.observability.setup import get_tracer, init_observability, shutdown_observability
    from openjiuwen.extensions.observability.span_context import set_root_span, reset_state
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    source = Path(__file__).resolve().parents[3] / "bpf" / "agentsight_tool_marker.c"
    text = source.read_text()
    assert text.count("return 2;") == 1
    variants = {}
    denied = args.out / "denied.so"
    shutil.copyfile(args.marker, denied)
    variants["008"] = (denied, "Permission denied")
    symbols = ("agentsight_tool_marker_abi_version", "agentsight_tool_context_bind",
               "agentsight_tool_context_unbind", "agentsight_tool_context_switch")
    for symbol in (None, *symbols):
        name = "010" if not symbol else "011-" + symbol
        src = args.out / (name + ".c")
        lib = src.with_suffix(".so")
        src.write_text(text.replace(symbol, "omitted_symbol") if symbol
                       else text.replace("return 2;", "return 1;"))
        subprocess.run(["cc", "-shared", "-fPIC", "-o", lib, src], check=True, timeout=30)
        exports = subprocess.check_output(["nm", "-D", "--defined-only", lib], text=True)
        (args.out / (name + ".symbols")).write_text(exports)
        assert all((s in exports) == (s != symbol) for s in symbols)
        variants[name] = (lib, symbol or "requires marker ABI 2")

    records = []
    class Warnings(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    async def body():
        Path(name).write_bytes(b"ok")
        return "ok"

    if host:
        host.configure({"AGENTSIGHT_SELECT_FILE_OPEN": []})
        host.cmd("start")
        host.wait(lambda s: s["target_state"] == 1)
        variants = {"positive": (args.marker, None), **variants, "restored": (args.marker, None)}
    logger = logging.getLogger(agentsight.__name__)
    handler = Warnings(logging.WARNING)
    logger.addHandler(handler)
    exporter = InMemorySpanExporter()
    config = ObservabilityConfig(service_name="marker-test", backend="otlp")
    init_observability(config, span_exporter_override=exporter)
    results = []
    try:
        for name, (path, reason) in variants.items():
            sha = digest(path)
            if path == denied:
                path.chmod(0)
                assert not os.access(path, os.R_OK)
            records.clear()
            processor = agentsight.AgentSightSpanProcessor(str(path))
            try:
                assert processor.available == (reason is None), (name, records)
                if reason:
                    assert any(reason in r for r in records), (name, records)
                if host:
                    host.ready()
                # Mirror inject.py: failed processors must not be registered.
                if processor.available:
                    init_observability(config, additional_span_processors=(processor,))
                offset = len(exporter.get_finished_spans())
                root = get_tracer("marker-test").start_span("agent")
                set_root_span(root)
                try:
                    tool = LocalFunction(ToolCard(id=name, name="probe", description="marker control"), body)
                    assert asyncio.run(tool.invoke({})) == "ok" and Path(name).read_bytes() == b"ok"
                    span, = exporter.get_finished_spans()[offset:]
                    assert span.context.is_valid and span.context.trace_flags.sampled
                    assert span.parent.span_id == root.context.span_id
                    assert span.context.trace_id == root.context.trace_id and not processor._live
                    results.append(dict(case=name, marker_sha=sha, warnings=records.copy(),
                                        business="ok", available=processor.available, name=span.name,
                                        pid=os.getpid(), tid=threading.get_native_id(), flags=int(span.context.trace_flags),
                                        root_id=f"{root.context.span_id:016x}",
                                        trace=f"{span.context.trace_id:032x}", span=f"{span.context.span_id:016x}"))
                    save(args.out / "marker-checks.json", results)
                finally:
                    root.end()
                    reset_state()
            finally:
                processor.shutdown()
            if host:
                host.ready()
        if host:
            stats = host.stop()
            assert not any(stats[k] for k in ("invalid_records", "backend_errors", "queue_dropped_events", "output_dropped_records",
                                              "kernel_ring_dropped", "aggregate_overflow"))
            expected = {(r["trace"], r["span"]) for r in results if r["available"]}
            assert len(expected) == 2
            for event in host.events:
                assert (event["trace_id"], event["parent_span_id"]) in expected, event
            for r in results:
                hits = [e for e in host.events if e["payload"]["filepath"] == r["case"]]
                assert len(hits) == int(r["available"]), (r, hits)
                if hits:
                    assert (hits[0]["trace_id"], hits[0]["parent_span_id"]) == (r["trace"], r["span"])
            save(args.out / "checks.json", {"controls": len(results), "event_count": len(host.events)})
    finally:
        denied.chmod(0o600)
        logger.removeHandler(handler)
        shutdown_observability()
    print(f"{len(results)} marker controls, source SHA-256 {digest(source)}")

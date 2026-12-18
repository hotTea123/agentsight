"""Real Jiuwen callback -> BPF -> public C ABI -> Go -> OTLP -> Jaeger.

Requires an already running local OTLP receiver and Jaeger query service.
Never changes/stops backend services. All mutations target a fresh workdir.
Run separately from test_live.py; that test intentionally remains offline.
"""
import argparse
import asyncio
import contextvars
import ctypes
import json
import os
import re
import socket
from pathlib import Path
import subprocess
import sys
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.error
import urllib.request

KINDS = ["FILE_OPEN", "FILE_WRITE", "FILE_RENAME", "EXEC", "FILE_DELETE",
         "DIR_CREATE", "DIR_DELETE", "FILE_TRUNCATE", "FILE_READ"]
SELECT_NAMES = ["AGENTSIGHT_SELECT_FILE_OPEN", "AGENTSIGHT_SELECT_FILE_WRITE",
                "AGENTSIGHT_SELECT_FILE_RENAME", "AGENTSIGHT_SELECT_PROCESS_EXEC",
                "AGENTSIGHT_SELECT_FILE_DELETE", "AGENTSIGHT_SELECT_DIR_CREATE",
                "AGENTSIGHT_SELECT_DIR_DELETE", "AGENTSIGHT_SELECT_FILE_TRUNCATE",
                "AGENTSIGHT_SELECT_FILE_READ"]
DATA = b"agentsight-v3-evidence\n"


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def save_capture_config(path, mask, queue_capacity=None):
    effective = mask or 255
    config = {"events": {name: [] for i, name in enumerate(SELECT_NAMES) if effective & (1 << i)},
              "discovery_interval_ms": 100}
    if queue_capacity is not None:
        config["queue_capacity"] = queue_capacity
    save(path, config)


def wait(predicate, processes=(), timeout=90):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        for process in processes:
            assert process.poll() is None, f"PID {process.pid} exited {process.returncode}"
        time.sleep(0.05)
    raise AssertionError("timed out waiting for readiness/data")


async def worker(args):
    from openjiuwen.core.foundation.tool import LocalFunction, ToolCard
    from openjiuwen.extensions.observability.config import ObservabilityConfig
    from openjiuwen.extensions.observability.setup import init_observability, force_flush_provider
    from openjiuwen.extensions.observability.span_context import get_current_tool_span
    from jiuwenswarm.agents.harness.agent_observability import (
        sync_agent_observability, open_agent_run_span, close_agent_run_span, shutdown_agent_observability)
    import openjiuwen.extensions.observability.callback_handler as callback

    processors = ()
    if args.mode != "off":
        from agentarts_instrumentation.openjiuwen.agentsight import AgentSightSpanProcessor
        processor = AgentSightSpanProcessor(str(args.marker))
        assert processor.available, "AgentSight marker ABI 2 or SDK hooks unavailable"
        processors = (processor,)
    init_observability(
        ObservabilityConfig(service_name=args.service, backend="otlp",
                            exporter="otlp_http", endpoint=args.endpoint),
        additional_span_processors=processors,
    )
    sync_agent_observability()
    save(args.workdir / "initialized.json", {"pid":os.getpid(), "python":sys.version,
        "callback":callback.__file__, "tool_module":sys.modules[LocalFunction.__module__].__file__})
    index = 0
    while True:
        gate = args.workdir / f"job-{index}.json"
        while not gate.exists():
            await asyncio.sleep(0.05)
        job = json.loads(gate.read_text())
        if job.get("stop"):
            break
        case = job["case"]
        base = args.workdir / case
        base.mkdir()
        operations, tools = [], []
        model = job.get("model", "direct")
        labels = ["a", "b"] if model in ("parallel", "gather", "taskgroup") else ["a"]
        for label in labels:
            path = base / label
            path.mkdir()
            (path / "input").write_bytes(DATA)
            (path / "out").write_bytes(DATA)
            (path / "full").mkdir()
            (path / "full" / "child").write_text("keep")

        def files(label, context):
            path = base / label
            def op(kind, target, function, **detail):
                row = dict(kind=kind, path=str(target), **context, **detail)
                row["call_started_ns"] = time.monotonic_ns()
                try:
                    result = function()
                    row["errno"] = 0
                    if isinstance(result, bytes): row["bytes"] = len(result)
                    elif isinstance(result, int): row["result"] = result
                except OSError as error:
                    row["errno"] = error.errno
                    result = None
                row["call_ended_ns"] = time.monotonic_ns()
                operations.append(row)
                return result

            if case == "fd-lifecycle":
                def child_expect(kind, target, allowed=True):
                    operations.append(dict(kind=kind, path=str(target), errno=0,
                                           expect_evidence=allowed, **context))

                socket_check = ("try:\n"
                    " os.write(fd,b'x')\n"
                    "except OSError as error:\n"
                    " assert error.errno in (errno.EPIPE,errno.ENOTCONN,errno.ENOTSOCK),error\n"
                    "else:\n"
                    " raise AssertionError('unconnected socket write unexpectedly succeeded')\n")
                socket_stage = ("import errno,os,socket,sys\nfd=int(sys.argv[1])\n"
                    "s=socket.socket()\nos.dup2(s.fileno(),fd)\nos.close(s.fileno())\n" +
                    socket_check + "os.close(fd)\n")
                cloexec_stage = ("import os,sys; fd=int(sys.argv[1]); "
                    "f=os.open(sys.argv[2],os.O_CREAT|os.O_RDWR,0o600); os.dup2(f,fd); "
                    "os.close(f); os.set_inheritable(fd,False); "
                    "os.execv(sys.executable,[sys.executable,'-B','-c',sys.argv[3],str(fd)])")
                cloexec_path = path / "cloexec-stale"
                subprocess.run([sys.executable, "-B", "-c", cloexec_stage, "100",
                                str(cloexec_path), socket_stage], check=True)
                child_expect("EXEC", sys.executable)
                child_expect("FILE_OPEN", cloexec_path)
                child_expect("FILE_WRITE", cloexec_path, False)

                dup_stage = ("import errno,os,socket,sys\nfd=int(sys.argv[1])\n"
                    "f=os.open(sys.argv[2],os.O_CREAT|os.O_RDWR,0o600)\nos.dup2(f,fd)\n"
                    "os.close(f)\nos.close(fd)\ns=socket.socket()\nos.dup2(s.fileno(),fd)\n"
                    "os.close(s.fileno())\n" + socket_check + "os.close(fd)\n")
                dup_path = path / "dup-last-reference"
                subprocess.run([sys.executable, "-B", "-c", dup_stage, "100", str(dup_path)], check=True)
                child_expect("EXEC", sys.executable)
                child_expect("FILE_OPEN", dup_path)
                child_expect("FILE_WRITE", dup_path, False)

                fifo = path / "replace-fifo"
                replacement = path / "replacement"
                os.mkfifo(fifo)
                fd = op("FILE_OPEN", fifo, lambda: os.open(fifo, os.O_RDWR))
                wake_fd = op("FILE_OPEN", fifo, lambda: os.open(fifo, os.O_WRONLY))
                new_fd = op("FILE_OPEN", replacement,
                            lambda: os.open(replacement, os.O_CREAT | os.O_RDWR, 0o600))
                reader_context = contextvars.copy_context()
                reader_errors = []
                def reader():
                    try:
                        result = op("FILE_READ", fifo, lambda: os.read(fd, 1), role="blocked-original")
                        assert result == b"x"
                    except BaseException as error:
                        reader_errors.append(error)
                thread = threading.Thread(target=lambda: reader_context.run(reader))
                thread.start()
                read_syscall = 0 if os.uname().machine == "x86_64" else 63
                def entered_original_read():
                    try:
                        fields = Path(f"/proc/self/task/{thread.native_id}/syscall").read_text().split()
                        return len(fields) > 1 and int(fields[0]) == read_syscall and int(fields[1], 0) == fd
                    except (FileNotFoundError, PermissionError, ValueError):
                        return False
                wait(entered_original_read, timeout=10)
                os.dup2(new_fd, fd)
                op("FILE_WRITE", replacement, lambda: os.write(fd, b"new"), role="fd-replacement")
                op("FILE_WRITE", fifo, lambda: os.write(wake_fd, b"x"), role="wake-original")
                thread.join(10)
                assert not thread.is_alive() and not reader_errors, reader_errors
                os.close(new_fd)
                os.close(wake_fd)
                os.close(fd)
                return 1

            if case == "identity-openat":
                for directory in ("dir-a", "dir-b"):
                    (path / directory).mkdir()
                    (path / directory / "data").write_bytes(b"")
                libc = ctypes.CDLL(None, use_errno=True)
                libc.syscall.restype = ctypes.c_long
                directory_a = os.open(path / "dir-a", os.O_RDONLY | os.O_DIRECTORY)
                directory_b = os.open(path / "dir-b", os.O_RDONLY | os.O_DIRECTORY)
                try:
                    fd_a = op("FILE_OPEN", "data", lambda: libc.openat(directory_a, b"data", os.O_RDWR),
                              syscall_name="openat", dirfd=directory_a, identity="a")
                    fd_b = op("FILE_OPEN", "data", lambda: libc.openat(directory_b, b"data", os.O_RDWR),
                              syscall_name="openat", dirfd=directory_b, identity="b")
                    op("FILE_WRITE", "data", lambda: os.write(fd_a, b"aaa"), identity="a")
                    op("FILE_WRITE", "data", lambda: os.pwrite(fd_a, b"bb", 3), identity="a")
                    op("FILE_WRITE", "data", lambda: os.write(fd_b, b"ccccccc"), identity="b")
                    op("FILE_READ", "data", lambda: os.pread(fd_a, 5, 0), identity="a")
                    op("FILE_READ", "data", lambda: os.pread(fd_b, 7, 0), identity="b")
                    op("FILE_WRITE", "data", lambda: os.write(fd_a, b""), identity="a-zero")
                    os.close(fd_a)
                    os.close(fd_b)
                finally:
                    os.close(directory_a)
                    os.close(directory_b)
                stale_path = path / "stale"
                stale_fd = op("FILE_OPEN", stale_path, lambda: os.open(stale_path, os.O_CREAT | os.O_RDWR, 0o600))
                # arm64 close_range=436. The socket reuses the descriptor without
                # creating a regular-file open instance; its write must not inherit stale_path.
                assert libc.syscall(ctypes.c_long(436), ctypes.c_uint(stale_fd), ctypes.c_uint(stale_fd), ctypes.c_uint(0)) == 0
                sock = socket.socket()
                assert sock.fileno() == stale_fd
                try:
                    try:
                        os.write(stale_fd, b"socket")
                    except OSError:
                        pass
                finally:
                    sock.close()
                return 1

            if case.startswith("timing-"):
                if case == "timing-blocking":
                    fifo = path / "fifo"
                    os.mkfifo(fifo)
                    fd = op("FILE_OPEN", fifo, lambda:os.open(fifo, os.O_RDWR))
                    # A plain thread has no propagated tool context; only the
                    # main-thread reads are evidence. Each read blocks inside
                    # the syscall until the helper writes, not between calls.
                    for _ in range(2):
                        def release():
                            time.sleep(0.15)
                            os.write(fd, b"x")
                        thread = threading.Thread(target=release)
                        thread.start()
                        assert op("FILE_READ", fifo, lambda:os.read(fd, 1)) == b"x"
                        thread.join()
                        time.sleep(0.1)
                    os.close(fd)
                    return 2
                fd = op("FILE_OPEN", path/"input", lambda:os.open(path/"input", os.O_RDONLY))
                out = op("FILE_OPEN", path/"out", lambda:os.open(path/"out", os.O_RDWR))
                repetitions = 1 if case == "timing-single" else 3
                if case == "timing-flush": repetitions = 12000
                for i in range(repetitions):
                    op("FILE_READ", path/"input", lambda:os.pread(fd, 1, 0))
                    op("FILE_WRITE", path/"out", lambda:os.pwrite(out, b"x", 0))
                    if case == "timing-gaps" and i < repetitions-1: time.sleep(0.15)
                    if case == "timing-flush": time.sleep(0.001)
                os.close(fd); os.close(out)
                return repetitions

            fd = op("FILE_OPEN", path/"input", lambda:os.open(path/"input", os.O_RDONLY))
            assert fd is not None
            op("FILE_READ", path/"input", lambda:os.read(fd, len(DATA)))
            op("FILE_READ", path/"input", lambda:os.pread(fd, 3, 0))
            result = op("FILE_READ", path/"input", lambda:os.readv(fd, [bytearray(5)]))  # EOF
            assert result == 0
            op("FILE_WRITE", path/"input", lambda:os.write(fd,b"no"))  # EBADF with known path
            op("FILE_TRUNCATE", path/"input", lambda:os.ftruncate(fd,1),requested_length=1)  # early EBADF, before do_truncate
            os.close(fd)
            wfd = op("FILE_OPEN",path/"writeonly",lambda:os.open(path/"writeonly",os.O_CREAT|os.O_WRONLY,0o600))
            op("FILE_READ",path/"writeonly",lambda:os.read(wfd,1))
            os.close(wfd)
            op("FILE_OPEN", path/"missing", lambda:os.open(path/"missing",os.O_RDONLY))
            out = op("FILE_OPEN",path/"out",lambda:os.open(path/"out",os.O_CREAT|os.O_RDWR|os.O_TRUNC,0o600))
            assert os.fstat(out).st_size == 0
            operations.append(dict(kind="FILE_TRUNCATE",path=str(path/"out"),errno=0,requested_length=0,**context))
            op("FILE_WRITE",path/"out",lambda:os.write(out,DATA))
            op("FILE_WRITE",path/"out",lambda:os.write(out,b""))
            op("FILE_WRITE",path/"out",lambda:os.pwrite(out,b"abc",0))
            op("FILE_WRITE",path/"out",lambda:os.writev(out,[b"ab",b"c"]))
            op("FILE_TRUNCATE",path/"out",lambda:os.ftruncate(out,4),requested_length=4)
            os.close(out)
            op("FILE_TRUNCATE",path/"out",lambda:os.truncate(path/"out",2),requested_length=2)
            op("FILE_TRUNCATE",path/"missing",lambda:os.truncate(path/"missing",0),requested_length=0)
            op("FILE_RENAME",path/"renamed",lambda:os.rename(path/"out",path/"renamed"),source_path=str(path/"out"))
            op("FILE_RENAME",path/"never",lambda:os.rename(path/"missing",path/"never"),source_path=str(path/"missing"))
            op("FILE_DELETE",path/"renamed",lambda:os.unlink(path/"renamed"))
            op("FILE_DELETE",path/"missing",lambda:os.unlink(path/"missing"))
            op("DIR_CREATE",path/"new",lambda:os.mkdir(path/"new"))
            op("DIR_CREATE",path/"new",lambda:os.mkdir(path/"new"))
            op("DIR_DELETE",path/"new",lambda:os.rmdir(path/"new"))
            op("DIR_DELETE",path/"full",lambda:os.rmdir(path/"full"))
            # Explicit *at variants and relative paths: preserve arguments, do
            # not silently turn dirfd-relative names into guessed absolute paths.
            directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            libc = ctypes.CDLL(None, use_errno=True)
            def ccall(function, *arguments):
                result = function(*arguments)
                if result < 0:
                    code = ctypes.get_errno()
                    raise OSError(code, os.strerror(code))
                return result
            class OpenHow(ctypes.Structure):
                _fields_ = [("flags",ctypes.c_uint64),("mode",ctypes.c_uint64),("resolve",ctypes.c_uint64)]
            how=OpenHow(os.O_CREAT|os.O_RDWR|os.O_TRUNC,0o600,0)
            libc.syscall.restype=ctypes.c_long
            relative="at-file"
            # openat2 is syscall 437 on the verified arm64 / intended amd64 targets.
            afd=op("FILE_OPEN",relative,lambda:ccall(libc.syscall,ctypes.c_long(437),ctypes.c_int(directory),
                ctypes.c_char_p(relative.encode()),ctypes.byref(how),ctypes.c_size_t(ctypes.sizeof(how))),syscall_name="openat2",dirfd=directory)
            assert afd is not None, "openat2 is required by this variant acceptance test"
            operations.append(dict(kind="FILE_TRUNCATE",path=relative,errno=0,requested_length=0,syscall_name="openat2",**context))
            op("FILE_WRITE",relative,lambda:os.write(afd,b"at"))
            os.close(afd)
            op("FILE_RENAME","at-renamed",lambda:ccall(libc.renameat2,directory,b"at-file",directory,b"at-renamed",1),source_path=relative,syscall_name="renameat2")
            op("FILE_DELETE","at-renamed",lambda:os.unlink("at-renamed",dir_fd=directory),dirfd=directory)
            op("DIR_CREATE","at-dir",lambda:os.mkdir("at-dir",dir_fd=directory),dirfd=directory)
            op("DIR_DELETE","at-dir",lambda:os.rmdir("at-dir",dir_fd=directory),dirfd=directory)
            os.close(directory)
            # exec and shell FD redirection exercise process inheritance + dup.
            result = subprocess.run(["/bin/sh","-c",'printf sub > "$1"',"sh",str(path/"sub")],check=True)
            operations.append(dict(kind="EXEC",path="/bin/sh",errno=0,**context))
            operations.append(dict(kind="FILE_WRITE",path=str(path/"sub"),errno=0,result=3,**context))
            return len(DATA)

        root = open_agent_run_span(session_id=f"e2e-{case}",mode="agent")
        assert root is not None
        root_context = root.get_span_context()
        async def invoke(label, execution):
            completed = asyncio.Event()
            def context(record_label=None):
                span = get_current_tool_span()
                assert span is not None and span.is_recording()
                c = span.get_span_context()
                record = dict(trace_id=f"{c.trace_id:032x}",parent_span_id=f"{c.span_id:016x}",
                              label=label if record_label is None else record_label)
                identity = (record["trace_id"], record["parent_span_id"], record["label"])
                if not any((t["trace_id"], t["parent_span_id"], t["label"]) == identity for t in tools):
                    tools.append(record)
                return record
            async def body():
                c = context()
                await asyncio.sleep(0.01)

                def evidence(tag, allowed=True, expected=None):
                    if expected is None:
                        span = get_current_tool_span()
                        assert span is not None and span.is_recording()
                        span_context = span.get_span_context()
                        record = dict(trace_id=f"{span_context.trace_id:032x}",
                                      parent_span_id=f"{span_context.span_id:016x}", label=label)
                    else:
                        record = dict(expected)
                    target = path / tag
                    def call(kind, function):
                        row = dict(kind=kind, path=str(target), expect_evidence=allowed, **record)
                        row["call_started_ns"] = time.monotonic_ns()
                        try:
                            result = function()
                            row["errno"] = 0
                            if isinstance(result, int):
                                row["result"] = result
                        except OSError as error:
                            row["errno"] = error.errno
                            result = None
                        row["call_ended_ns"] = time.monotonic_ns()
                        operations.append(row)
                        return result
                    fd = call("FILE_OPEN", lambda: os.open(target, os.O_CREAT | os.O_RDWR, 0o600))
                    call("FILE_WRITE", lambda: os.write(fd, b"x"))
                    os.close(fd)

                if case == "context-cross":
                    loop = asyncio.get_running_loop()
                    callback_done = loop.create_future()
                    def callback():
                        try:
                            evidence("context-callback")
                        finally:
                            callback_done.set_result(None)
                    loop.call_soon(callback)
                    await callback_done
                    evidence("context-callback-resumed")

                    delayed_tasks = []
                    delayed_contexts = []
                    async def recurse(depth):
                        # SDK selectors follow the scheduled Context, including
                        # explicit empty contexts, without a native stack limit.
                        evidence(f"context-depth-{depth}", depth % 2 == 0, c)
                        if depth == 0:
                            delayed_contexts.append(contextvars.Context())
                            async def delayed():
                                evidence("context-delayed-task", False, c)
                            delayed_tasks.append(asyncio.create_task(delayed(), context=contextvars.Context()))
                            raise RuntimeError("context unwind")
                        ctx = contextvars.Context() if depth % 2 == 0 else original.copy()
                        await asyncio.create_task(recurse(depth - 1), context=ctx)
                    original = contextvars.copy_context()
                    try:
                        await recurse(10)
                    except RuntimeError as error:
                        assert str(error) == "context unwind"
                    await asyncio.gather(*delayed_tasks)
                    for ctx in delayed_contexts:
                        await loop.run_in_executor(None, ctx.run, evidence, "context-delayed-run", False, c)
                    evidence("context-restored")
                    return 1

                if case == "copy-overflow-cross":
                    evidence("copy-overflow-before")
                    copied = [contextvars.copy_context() for _ in range(9000)]
                    copied.append(contextvars.copy_context())
                    async def run_copied_context():
                        evidence("copy-overflow-cross-task", True, c)
                    await asyncio.create_task(run_copied_context(), context=copied[-1])
                    evidence("copy-overflow-after")
                    assert len(copied) == 9001
                    return 1

                if case in ("tool-overflow", "tool-overflow-poison"):
                    delayed_tasks = []
                    delayed_contexts = []
                    poisoned_span = None
                    async def nested(depth):
                        current = context()
                        evidence(f"tool-depth-{depth}-before")
                        nonlocal poisoned_span
                        if depth == 9:
                            poisoned_span = get_current_tool_span()
                        if depth < 10:
                            async def child_body():
                                return await nested(depth + 1)
                            child = LocalFunction(
                                ToolCard(id=f"{case}-{label}-{depth + 1}", name=f"{case}-{label}-{depth + 1}",
                                         description="overflow acceptance"), child_body)
                            await child.invoke({})
                        else:
                            delayed_contexts.append(contextvars.copy_context())
                            async def delayed():
                                evidence("tool-delayed-task", False)
                            delayed_tasks.append(asyncio.create_task(delayed()))
                            child_path = path / "tool-delayed-process"
                            subprocess.run(["/bin/sh", "-c", 'printf x > "$1"', "sh", str(child_path)], check=True)
                            operations.append(dict(kind="EXEC", path="/bin/sh", errno=0, **current))
                            operations.append(dict(kind="FILE_WRITE", path=str(child_path), errno=0,
                                                   bytes=1, **current))
                            if case == "tool-overflow-poison":
                                marker = ctypes.CDLL(str(args.marker))
                                marker.agentsight_tool_context_unbind.argtypes = [
                                    ctypes.c_uint64, ctypes.POINTER(ctypes.c_ubyte)]
                                span_id = (ctypes.c_ubyte * 8).from_buffer_copy(
                                    poisoned_span.get_span_context().span_id.to_bytes(8, "big"))
                                marker.agentsight_tool_context_unbind(id(asyncio.current_task()), span_id)
                        if depth == 8:
                            await asyncio.gather(*delayed_tasks)
                            for ctx in delayed_contexts:
                                await asyncio.get_running_loop().run_in_executor(
                                    None, ctx.run, evidence, "tool-delayed-context", False, current)
                        # Exact unbind at depth 9 must not invalidate siblings or ancestors.
                        allowed = not (depth == 9 and case == "tool-overflow-poison")
                        evidence(f"tool-depth-{depth}-after", allowed)
                        return 1
                    result = await nested(1)
                    if case == "tool-overflow-poison":
                        async def fresh_body():
                            context("fresh")
                            evidence("fresh-task-after-poison", True)
                        fresh_tool = LocalFunction(
                            ToolCard(id=f"{case}-fresh", name=f"{case}-fresh",
                                     description="fresh Task recovery"), fresh_body)
                        await asyncio.create_task(fresh_tool.invoke({}))
                    return result

                if execution == "thread": return await asyncio.to_thread(files,label,c)
                if execution == "nested":
                    async def child(): return files(label,c)
                    return await asyncio.create_task(child())
                if execution in ("gather","taskgroup"):
                    async def child(sub):
                        await asyncio.sleep(0.01)
                        return files(sub,c)
                    if execution == "gather": await asyncio.gather(child("a"),child("b"))
                    else:
                        async with asyncio.TaskGroup() as group:
                            group.create_task(child("a")); group.create_task(child("b"))
                    return 1
                if execution == "process":
                    result = await asyncio.to_thread(files,label,c)
                else: result = files(label,c)
                completed.set()
                if execution == "error": raise RuntimeError("intentional e2e error")
                if execution == "cancel": await asyncio.Event().wait()
                return result
            def sync_body(): return files(label,context())
            function = LocalFunction(ToolCard(id=f"{case}-{label}",name=f"{case}-{label}",description="BPF acceptance"),sync_body if execution=="sync" else body)
            try:
                if execution == "cancel":
                    task=asyncio.create_task(function.invoke({}))
                    await completed.wait(); task.cancel(); await task
                else: await function.invoke({})
            except (RuntimeError,asyncio.CancelledError):
                assert execution in ("error","cancel")
            assert get_current_tool_span() is None
        try:
            if model == "parallel": await asyncio.gather(invoke("a","direct"),invoke("b","thread"))
            else: await invoke("a",model)
            # Outside-tool operations must never inherit the completed binding.
            (base/"outside-tool").write_text("outside")
            (base/"outside-tool").unlink()
        finally:
            close_agent_run_span(root,session_id=f"e2e-{case}",output="done")
        force_flush_provider()
        save(args.workdir/f"done-{index}.json",dict(case=case,tools=tools,operations=operations,
            trace_id=f"{root_context.trace_id:032x}",root_span_id=f"{root_context.span_id:016x}"))
        index += 1
    shutdown_agent_observability()


def records(path):
    if not path.exists(): return []
    result=[]
    for line in path.read_text().splitlines():
        try: result.append(json.loads(line))
        except json.JSONDecodeError: pass  # Last line can be in flight.
    return result


def check_probes(args, pid, mask, case):
    """Inspect only FDs owned by the test host, never infer unloading from output."""
    if not args.bpftool:
        return {"checked":False,"reason":"--bpftool not supplied"}
    programs=set()
    links=set()
    for entry in Path(f"/proc/{pid}/fdinfo").iterdir():
        try: text=entry.read_text()
        except FileNotFoundError: continue
        programs.update(int(i) for i in re.findall(r"^prog_id:\s*(\d+)",text,re.M))
        links.update(int(i) for i in re.findall(r"^link_id:\s*(\d+)",text,re.M))
    result=json.loads(subprocess.check_output([str(args.bpftool),"-j","prog","show"],timeout=30))
    info=[p for p in result if p["id"] in programs]
    names={p["name"] for p in info}
    groups={
        "trace_openat":bool(mask & (1|2|128|256)),
        "trace_openat2_enter":bool(mask & (1|2|128|256)),
        "trace_write_enter":bool(mask&2),"trace_read_enter":bool(mask&256),
        "span_read_file":bool(mask&256),"span_readv_file":bool(mask&256),
        "span_write_file":bool(mask&2),"span_writev_file":bool(mask&2),
        "span_open_inst":bool(mask&(2|128|256)),
        "span_free_inst":bool(mask&(2|128|256)),
        "span_fdget":bool(mask&(2|128|256)),
        "trace_renameat":bool(mask&4),"trace_unlinkat":bool(mask&(16|64)),
        "trace_mkdirat":bool(mask&32),"trace_ftruncate":bool(mask&128),
        "execve_enter":bool(mask&8),"execve_exit":bool(mask&8),
        "execveat_enter":bool(mask&8),"execveat_exit":bool(mask&8),
        "handle_exec":True,"handle_exit":True,"python_tool_context_bind":True,
        "python_tool_context_unbind":True,"python_tool_context_switch":True,
        "python_task_step_enter":False,"python_task_step_exit":False,"python_task_init_enter":False,
        "python_copy_context_enter":False,"python_copy_context_exit":False,
        "python_context_run_enter":False,"python_context_run_exit":False,
    }
    for name,enabled in groups.items():
        assert (name in names or name[:15] in names)==enabled,(case,name,enabled,sorted(names))
    marker_ids = {p["id"] for p in info if p["name"].startswith("python_tool_con")}
    assert len(marker_ids) == 3, (case, "expected bind, unbind and switch", marker_ids)
    assert links,"no attached BPF links owned by host"
    result=dict(checked=True,mask=mask,programs=info,link_ids=sorted(links))
    save(args.workdir/(case+"-probes.json"),result)
    return {"checked":True,"program_count":len(info),"link_count":len(links)}


def verify(args, expected, events, mask, enabled=True):
    selected={name for i,name in enumerate(KINDS) if mask & (1<<i)} if enabled else set()
    ids={(t["trace_id"],t["parent_span_id"]) for t in expected["tools"]}
    rows=[e for e in events if e.get("record")=="event"]
    for e in rows:
        assert e["trace_id"] == expected["trace_id"], ("evidence escaped to another trace", e)
        assert (e["trace_id"],e["parent_span_id"]) in ids,e
        assert KINDS[e["event_type"]-1] in selected,e
        assert "outside-tool" not in json.dumps(e),e
        assert e["span_id"] != e["parent_span_id"]
        if e["event_type"] in (2,9):
            p=e["payload"]
            assert p["timing_complete"] and p["timed_count"]==p["count"],e
            elapsed=p["last_timestamp_ns"]-p["first_timestamp_ns"]
            assert p["timestamp"]==p["first_timestamp_ns"],e
            assert elapsed==p["elapsed_time_with_gaps_ns"]==p["duration_ns"]==e["duration_ns"]>0,e
            assert 0 < p["max_syscall_duration_ns"] <= p["syscall_time_sum_ns"] <= elapsed,e
            assert p["syscall_time_sum_ns"] <= p["count"]*p["max_syscall_duration_ns"],e
            if p["count"]==1:
                assert elapsed==p["syscall_time_sum_ns"]==p["max_syscall_duration_ns"],e
    assert len({e["span_id"] for e in rows})==len(rows)
    checked_operations=[] if args.pressure else [op for op in expected["operations"] if op.get("expect_evidence", True)]
    for op in expected["operations"]:
        if op.get("expect_evidence", True):
            continue
        assert not any(e["payload"]["event"] == op["kind"] and
                       (op["kind"] == "EXEC" or e["payload"].get("filepath") == op["path"])
                       for e in rows), ("suppressed evidence escaped", op, rows)
    if expected["case"] == "identity-openat":
        writes = [e["payload"] for e in rows if e["payload"]["event"] == "FILE_WRITE" and
                  e["payload"].get("filepath") == "data"]
        reads = [e["payload"] for e in rows if e["payload"]["event"] == "FILE_READ" and
                 e["payload"].get("filepath") == "data"]
        assert sorted((p["count"], p["total_bytes"]) for p in writes) == [(1, 7), (3, 5)], writes
        assert sorted((p["count"], p["total_bytes"]) for p in reads) == [(1, 5), (1, 7)], reads
        assert not any(e["payload"]["event"] == "FILE_WRITE" and
                       str(e["payload"].get("filepath", "")).endswith("/stale") for e in rows), rows
    if expected["case"] == "fd-lifecycle":
        roles = {op.get("role") for op in expected["operations"]}
        assert {"blocked-original", "fd-replacement", "wake-original"} <= roles, roles
    if expected["case"] == "context-cross":
        paths = {str(op["path"]) for op in expected["operations"]}
        for suffix in ("context-callback", "context-callback-resumed", "context-depth-0",
                       "context-delayed-task", "context-delayed-run"):
            assert any(path.endswith(suffix) for path in paths), (suffix, paths)
    if expected["case"] == "copy-overflow-cross":
        paths = {str(op["path"]) for op in expected["operations"]}
        assert any(path.endswith("copy-overflow-before") for path in paths)
        assert any(path.endswith("copy-overflow-cross-task") for path in paths)
        assert any(path.endswith("copy-overflow-after") for path in paths)
    if expected["case"] in ("tool-overflow", "tool-overflow-poison"):
        unique_tools = {(t["trace_id"], t["parent_span_id"]) for t in expected["tools"]}
        assert len(expected["tools"]) == len(unique_tools)
        expected_tool_count = 11 if expected["case"] == "tool-overflow-poison" else 10
        assert len(unique_tools) == expected_tool_count, expected["tools"]
        assert sum(t["label"] == "fresh" for t in expected["tools"]) == (1 if expected_tool_count == 11 else 0)
        paths = {str(op["path"]) for op in expected["operations"]}
        for suffix in ("tool-depth-10-before", "tool-delayed-task", "tool-delayed-context", "tool-delayed-process"):
            assert any(path.endswith(suffix) for path in paths), (suffix, paths)
    for op in checked_operations:
        if op["kind"] not in selected: continue
        matches=[e for e in rows if e["parent_span_id"]==op["parent_span_id"] and
                 e["payload"]["event"]==op["kind"] and
                 e["payload"].get("filename" if op["kind"]=="EXEC" else "filepath")==op["path"]]
        assert matches, ("missing evidence",op)
        assert any(e["payload"].get("syscall_errno",0)==op["errno"] for e in matches),("wrong outcome",op,matches)
        if op["kind"] == "EXEC":
            for event in matches:
                payload = event["payload"]
                assert payload["duration_ns"] == event["duration_ns"] > 0, event
                assert isinstance(payload["command_truncated"], bool), event
                assert payload["syscall_return"] == -payload["syscall_errno"], event
                assert payload["outcome"] == ("error" if payload["syscall_errno"] else "success"), event
        if "requested_length" in op:
            assert any(e["payload"].get("requested_length")==op["requested_length"] for e in matches)
        if "source_path" in op:
            assert any(e["payload"].get("source_path")==op["source_path"] for e in matches)
        for key in ("dirfd","syscall_name"):
            if key in op: assert any(e["payload"].get(key)==op[key] for e in matches),(key,op,matches)
    # Sum aggregates per exact tool/path/outcome, not one syscall == one span.
    groups={}
    for op in checked_operations:
        if op["kind"] not in selected & {"FILE_READ","FILE_WRITE"}: continue
        key=(op["parent_span_id"],op["kind"],op["path"],op["errno"])
        count,total=groups.get(key,(0,0))
        groups[key]=(count+1,total+(op.get("bytes",op.get("result",0)) if op["errno"]==0 else 0))
    for (parent,kind,path,error),(count,total) in groups.items():
        matching=[e["payload"] for e in rows if e["parent_span_id"]==parent and e["payload"]["event"]==kind
                  and e["payload"].get("filepath")==path and e["payload"].get("syscall_errno",0)==error]
        assert sum(e["count"] for e in matching)==count,(kind,path,count,matching)
        assert sum(e["total_bytes"] for e in matching)==total,(kind,path,total,matching)
        calls=[op for op in checked_operations if op["parent_span_id"]==parent and
               op["kind"]==kind and op["path"]==path and op["errno"]==error]
        if all("call_started_ns" in op for op in calls):
            assert min(e["first_timestamp_ns"] for e in matching) >= min(op["call_started_ns"] for op in calls)
            assert max(e["last_timestamp_ns"] for e in matching) <= max(op["call_ended_ns"] for op in calls)
            assert sum(e["syscall_time_sum_ns"] for e in matching) <= sum(op["call_ended_ns"]-op["call_started_ns"] for op in calls)
        if expected["case"]=="timing-gaps":
            # No hard upper latency bound: scheduling can delay any syscall.
            # At least one batch must contain two calls separated by 150ms.
            assert any(e["elapsed_time_with_gaps_ns"]-e["syscall_time_sum_ns"]>=100_000_000 for e in matching),matching
        if expected["case"]=="timing-blocking":
            assert sum(e["syscall_time_sum_ns"] for e in matching)>=200_000_000,matching
        if expected["case"]=="timing-flush":
            assert len(matching)>=2,"periodic flush was not exercised"

    query=args.jaeger.rstrip("/")+"/api/traces/"+expected["trace_id"]
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def fetched():
        try:
            with opener.open(query,timeout=5) as response: result=json.load(response)
        except (urllib.error.URLError,TimeoutError): return None
        if not result.get("data"): return None
        spans=result["data"][0]["spans"]
        by_id={s["spanID"]:s for s in spans}
        needed={expected["root_span_id"]}|{t["parent_span_id"] for t in expected["tools"]}|{e["span_id"] for e in rows}
        return result if needed <= by_id.keys() else None
    trace=wait(fetched,timeout=45)
    spans=trace["data"][0]["spans"]
    child_spans=[s for s in spans if s["operationName"].startswith("agentsight.")]
    assert {s["spanID"] for s in child_spans}=={e["span_id"] for e in rows}
    by_id={s["spanID"]:s for s in spans}
    for t in expected["tools"]:
        s=by_id[t["parent_span_id"]]
        assert s["operationName"].startswith(("tool.", "execute_tool "))
        assert any(r["spanID"]==expected["root_span_id"] for r in s["references"])
    for event in rows:
        s=by_id[event["span_id"]]
        assert s["traceID"]==event["trace_id"]
        assert any(r["refType"]=="CHILD_OF" and r["spanID"]==event["parent_span_id"] for r in s["references"])
        tags={t["key"]:t["value"] for t in s["tags"]}
        assert tags["agentsight.correlation.source"]==event["payload"]["agentsight_correlation_source"]
        if "filepath" in event["payload"]: assert tags["file.path"]==event["payload"]["filepath"]
        for key in ("count","total_bytes","syscall_errno","syscall_return","requested_length",
                    "elapsed_time_with_gaps_ns","syscall_time_sum_ns","max_syscall_duration_ns","timing_complete","timed_count"):
            if key in event["payload"]: assert tags["agentsight."+key]==event["payload"][key],(key,tags)
        if event["event_type"] in (2,9):
            assert not any("negative duration" in w.lower() for w in (s.get("warnings") or [])),s
            # Jaeger query JSON uses microseconds and rounds/truncates sub-us data.
            assert abs(s["duration"]*1000-event["duration_ns"])<=1000,s
            assert abs(s["startTime"]*1000-event["wall_time_ns"])<=1000,s
    assert not any(s["operationName"].startswith("llm.") for s in spans)
    save(args.workdir/(expected["case"]+"-jaeger.json"),trace)
    return dict(case=expected["case"],passed=True,events=len(rows),trace_id=expected["trace_id"],
                jaeger_url=args.jaeger.rstrip("/")+"/trace/"+expected["trace_id"],
                sources=sorted({e["payload"]["agentsight_correlation_source"] for e in rows}))


def run(args):
    args.workdir.mkdir(parents=True,exist_ok=False)
    (args.workdir/"config").mkdir()
    save(args.workdir/"config/config.yaml", {
        "agent_observability":{"enabled":True,"service_name":args.service,
            "exporter":"otlp_http","endpoint":args.endpoint},
        "react":{"evolution":{"skill_evolution":False}}})
    environment=os.environ | {"JIUWENSWARM_DATA_DIR":str(args.workdir),
        "agentsight_tool_enhancement_enabled":"false", "agentarts_agentops_otel_agent_apm_enable":"off",
        "JIUWENSWARM_CONFIG_DIR":str(args.workdir/"config"),"PYTHONDONTWRITEBYTECODE":"1"}
    log=args.workdir/"host.jsonl"
    host_log=log.open("w"); app_log=(args.workdir/"worker.log").open("w")
    host=None; app=None; proxy=None
    proxy_bodies=[]
    host_endpoint=args.endpoint
    if args.export_retry:
        class RetryProxy(BaseHTTPRequestHandler):
            def log_message(self, *unused): pass
            def do_POST(self):
                body=self.rfile.read(int(self.headers["Content-Length"]))
                proxy_bodies.append(body)
                if len(proxy_bodies)<=2:
                    self.send_response(503); self.end_headers(); self.wfile.write(b'{}'); return
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                request=urllib.request.Request(args.endpoint,data=body,headers={"Content-Type":"application/json"})
                with opener.open(request,timeout=5) as response: result=response.read()
                self.send_response(200); self.end_headers(); self.wfile.write(result)
        proxy=ThreadingHTTPServer(("127.0.0.1",0),RetryProxy)
        threading.Thread(target=proxy.serve_forever,daemon=True).start()
        host_endpoint=f"http://127.0.0.1:{proxy.server_port}/v1/traces"
    cases=[("default",0,"direct"),("all",511,"direct")]+[("only-"+name.lower(),1<<i,"direct") for i,name in enumerate(KINDS)]
    cases += [("open-write",3,"direct"),("files-no-exec",503,"direct")]
    cases += [(model,511,model) for model in ("sync","parallel","nested","gather","taskgroup","thread","process","error","cancel")]
    cases += [("identity-openat",259,"direct"),("fd-lifecycle",267,"direct")]
    cases += [(name,259,"direct") for name in ("context-cross", "copy-overflow-cross")]
    cases += [(name,267,"direct") for name in ("tool-overflow", "tool-overflow-poison")]
    cases += [(name,258,"direct") for name in ("timing-single","timing-gaps","timing-blocking","timing-flush")]
    if args.quick: cases=cases[:2]
    if args.timing_only: cases=[c for c in cases if c[0].startswith("timing-")]
    if args.cases:
        selected_cases = set(args.cases)
        cases = [c for c in cases if c[0] in selected_cases]
        assert {c[0] for c in cases} == selected_cases, selected_cases - {c[0] for c in cases}
    if args.mode=="off": cases=[("disabled",511,"direct")]
    command=[sys.executable,"-B",str(Path(__file__).resolve()),"--worker","--workdir",str(args.workdir),
             "--marker",str(args.marker),"--service",args.service,"--endpoint",args.endpoint,"--mode",args.mode]
    results=[]
    try:
        if args.app_first:
            app=subprocess.Popen(command,stdout=app_log,stderr=subprocess.STDOUT,env=environment,cwd=args.workdir)
            wait(lambda:(args.workdir/"initialized.json").exists(),[app])
        initial_config=args.workdir/"capture-0.json"
        save_capture_config(initial_config,cases[0][1],2 if args.pressure else None)
        host_command=[str(args.host),"-service",args.service,"-endpoint",host_endpoint,"-config",str(initial_config)]
        if args.pressure: host_command += ["-pause","5s"]
        host=subprocess.Popen(host_command,
            stdin=subprocess.PIPE,stdout=host_log,stderr=subprocess.STDOUT,text=True)
        if app is None:
            # Confirm the host can wait for a business process not yet started.
            wait(lambda:any(r.get("record")=="state" and r.get("target_state")==1 for r in records(log)),[host])
            app=subprocess.Popen(command,stdout=app_log,stderr=subprocess.STDOUT,env=environment,cwd=args.workdir)
        wait(lambda:(args.workdir/"initialized.json").exists(),[app,host])
        for index,(case,mask,model) in enumerate(cases):
            before=len(records(log))
            if index:
                config_path=args.workdir/f"capture-{index}.json"
                save_capture_config(config_path,mask,2 if args.pressure else None)
                host.stdin.write(json.dumps(dict(command="reconfigure",config=str(config_path)))+"\n"); host.stdin.flush()
            if args.mode!="off":
                wait(lambda:any(r.get("record")=="state" and r.get("target_state")==3 for r in records(log)[before if index else 0:]),[app,host])
                probe_result=check_probes(args,host.pid,mask or 255,case)
            else: probe_result={"checked":False,"reason":"enhancement disabled"}
            save(args.workdir/f"job-{index}.json",dict(case=case,model=model))
            wait(lambda:(args.workdir/f"done-{index}.json").exists(),[app,host])
            expected=json.loads((args.workdir/f"done-{index}.json").read_text())
            # Stop/drain flushes aggregates before counting and Jaeger querying.
            before_stop=len(records(log))
            host.stdin.write('{"command":"pause"}\n'); host.stdin.flush()
            wait(lambda:any(r.get("record")=="paused" for r in records(log)[before_stop:]),[app,host])
            # paused is emitted only after stop, drain and exporter flush.
            results.append(verify(args,expected,records(log)[before:],mask or 255,args.mode!="off"))
            results[-1]["probes"]=probe_result
            print(json.dumps(results[-1]),flush=True)
        host.stdin.write('{"command":"stop"}\n'); host.stdin.flush()
        assert host.wait(timeout=30)==0
        final=records(log)[-1]; assert final["record"]=="stats",final
        for key in ("kernel_ring_dropped","aggregate_overflow","invalid","backend_errors","export_failed","export_dropped"):
            assert final[key]==0,(key,final)
        if any(case in ("identity-openat", "fd-lifecycle") for case, _, _ in cases):
            assert final["evidence_dropped"] >= 1, final
        elif args.app_first and args.quick and args.mode != "off":
            # quick app-first/all has one Popen. Its parent-side anonymous errpipe
            # has no security_file_open instance, so the EOF read must drop once.
            # Other cases use per-operation evidence assertions; a merged diagnostic
            # total of zero is not a valid acceptance requirement for them.
            assert final["evidence_dropped"] == 1, final
        assert (final["dropped"]>0) if args.pressure else (final["dropped"]==0),final
        assert final["enqueued"]==final["delivered"]==final["exported"],final
        if args.export_retry:
            assert len(proxy_bodies)>=3
            assert proxy_bodies[0]==proxy_bodies[1]==proxy_bodies[2],"retry changed payload/IDs"
        save(args.workdir/f"job-{len(cases)}.json",{"stop":True})
        assert app.wait(timeout=30)==0
        save(args.workdir/"verification.json",dict(passed=True,cases=results,stats=final,
            pressure=args.pressure,export_retry=args.export_retry,proxy_requests=len(proxy_bodies)))
    finally:
        for process in (host,app):
            if process is not None and process.poll() is None:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
        host_log.close(); app_log.close()
        if proxy is not None: proxy.shutdown(); proxy.server_close()


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--worker",action="store_true")
    parser.add_argument("--workdir",type=Path,required=True)
    parser.add_argument("--marker",type=Path,required=True)
    parser.add_argument("--host",type=Path)
    parser.add_argument("--bpftool",type=Path)
    parser.add_argument("--endpoint",default="http://127.0.0.1:4318/v1/traces")
    parser.add_argument("--jaeger",default="http://127.0.0.1:16686")
    parser.add_argument("--service",default="agentsight-v4-e2e")
    parser.add_argument("--mode",choices=["on","off"],default="on")
    parser.add_argument("--app-first",action="store_true")
    selection=parser.add_mutually_exclusive_group()
    selection.add_argument("--quick",action="store_true")
    selection.add_argument("--timing-only",action="store_true",help="single/gaps/blocked reads/concurrent periodic aggregation flush")
    selection.add_argument("--cases",nargs="+",help="run only the named acceptance cases")
    parser.add_argument("--pressure",action="store_true",help="force bounded queue drops; verify delivered subset only")
    parser.add_argument("--export-retry",action="store_true",help="local proxy rejects first two export requests with 503")
    args=parser.parse_args()
    if args.worker: asyncio.run(worker(args))
    else: run(args)

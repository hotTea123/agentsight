"""D-002 component regression. Keep the real request-path acceptance separate."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from functools import partial
from importlib.metadata import version
import threading

import aiofiles
from openjiuwen.core.sys_operation import LocalWorkConfig, OperationMode, SysOperation, SysOperationCard
from openjiuwen.harness.tools import EditFileTool, ReadFileTool, WriteFileTool

from worker import write

DATA = b"old" + b"a" * 246 + b"\n"


async def regression(w):
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
    tid = await loop.run_in_executor(None, threading.get_native_id)
    assert tid != threading.get_native_id()
    w.note("executor", tid=tid, aiofiles=version("aiofiles"), source=aiofiles.__file__)
    op = SysOperation(SysOperationCard(id="r3", mode=OperationMode.LOCAL,
                      work_config=LocalWorkConfig(sandbox_root=[str(w.h.out)], restrict_to_sandbox=True)))
    writer, reader, editor = WriteFileTool(op), ReadFileTool(op), EditFileTool(op)

    for i in range(3):
        folder = w.h.out / f"business-{i}"
        folder.mkdir()
        path = folder / "data.txt"
        for prefix, instance, params in (("write", writer, dict(content=DATA.decode())),
                                         ("read", reader, {}),
                                         ("edit", editor, dict(old_string="old", new_string="new"))):
            label = prefix + str(i)
            await w.invoke(label, instance=instance, inputs=dict(file_path=str(path), **params))
            assert path.read_bytes() == (DATA.replace(b"old", b"new") if prefix == "edit" else DATA)
            w.note("verified_file", label=label, path=str(path), size=len(DATA))

        async def helper():
            async with aiofiles.open(folder / "helper.cache", "wb") as f:
                assert await f.write(b"abc") == 3  # __aexit__ must flush buffered bytes.
            assert await loop.run_in_executor(None, threading.get_native_id) == tid
            await loop.run_in_executor(None, copy_context().run, write, folder / "copied")
            await loop.run_in_executor(None, partial(write, folder / "plain"))

        await w.invoke("helper" + str(i), helper)
        for name in ("helper.cache", "copied", "plain"):
            assert (folder / name).read_bytes() == b"abc"
        w.note("verified_controls", folder=str(folder), tid=tid)

    w.h.stop()
    for i in range(3):
        folder = w.h.out / f"business-{i}"
        path = str(folder / "data.txt")

        def records(prefix, kind):
            return [e for e in w.events(prefix + str(i)) if e["event_type"] == kind]

        def required(prefix, kind, target, size=None):
            hits = [e["payload"] for e in records(prefix, kind)
                    if e["payload"]["filepath"] == target and e["tid"] == tid]
            ok = [p for p in hits if p["outcome"] == "success" and p["syscall_errno"] == 0]
            assert ok, (i, prefix, kind, target, tid, hits)
            if kind == 9:
                # A tool can read the same file more than once (e.g. format detection).
                assert any(p["total_bytes"] > 0 for p in ok), (prefix, target, ok)
            if size is not None:
                assert sum(p["total_bytes"] for p in ok) == size

        required("write", 1, path)
        required("write", 2, path, 250)
        for prefix in ("read", "edit"):
            required(prefix, 1, path)
            required(prefix, 9, path)
        moves = [e["payload"] for e in records("edit", 3) if e["payload"]["destination_path"] == path]
        assert len(moves) <= 1
        dest = moves[0]["source_path"] if moves else path
        required("edit", 2, dest, 250)
        for name in ("helper.cache", "copied"):
            required("helper", 1, str(folder / name))
            required("helper", 2, str(folder / name), 3)
        assert not any(e["payload"].get("filepath") == str(folder / "plain") for e in w.h.events)
        w.check(f"D-002 component round {i+1}")

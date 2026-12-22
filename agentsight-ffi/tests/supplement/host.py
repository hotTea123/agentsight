"""Drive capture --control. Only the C process owns the ABI handle and eventfd."""
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import time


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Host:
    def __init__(self, args):
        self.out = args.out
        self.events = []
        self.history = []
        self.inbox = queue.Queue()
        self.links = {}
        self.log = (self.out / "host.jsonl").open("x", buffering=1)
        self.proc = subprocess.Popen([str(args.host), "--control"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()
        try:
            init = self._until("init")
            assert init["abi"] == 5
            self.uid = init["uid"]
            self.pid = init["pid"]
            self.prefix = Path(f"/proc/{os.getpid()}/root") if args.host_proc_root else Path("/")
            self.view = self.out / "proc"
            self.view.mkdir()
            for name, target in (("self", str(self.pid)), (str(os.getpid()), f"/proc/{os.getpid()}")):
                link = self.view / name
                link.symlink_to(target)
                self.links[link] = target
        except BaseException:
            self._finish()
            raise

    def _read(self):
        try:
            for line in self.proc.stdout:
                self.inbox.put(line)
        finally:
            self.inbox.put(None)

    def _until(self, op):
        deadline = time.monotonic() + 25
        while True:
            line = self.inbox.get(timeout=max(0, deadline - time.monotonic()))
            if line is None:
                raise RuntimeError(f"host exited before {op}, see host.jsonl and stderr")
            self.log.write(line)
            row = json.loads(line)
            if "payload" in row:
                self.events.append(row)
                continue
            assert row["op"] == op, row
            self.history.append(row)
            return row

    def cmd(self, op, value=None, expected=0):
        text = op if value is None else f"{op} {value}"
        if "\n" in text or "\r" in text or len(text.encode()) > 4198:
            raise ValueError("invalid control request")
        self.log.write(json.dumps({"request": text, "mono_ns": time.monotonic_ns()}) + "\n")
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()
        row = self._until("closed" if op == "quit" else op)
        assert row["rc"] == expected, (text, expected, row)
        if expected < 0:
            assert row["error"], row
        return row["stats"]

    def visible(self, path):
        return str(self.prefix / Path(path).relative_to("/"))

    def configure(self, events, **kw):
        cfg = {"events": events, "procfs_root": self.visible(self.view),
               "discovery_interval_ms": 100, **kw}
        path = self.out / f"config-{len(self.history):04}.json"
        save(path, cfg)
        self.cmd("set", self.visible(path))
        return path

    def wait(self, predicate, timeout=10):
        end = time.monotonic() + timeout
        while True:
            stats = self.cmd("stats")
            if predicate(stats):
                return stats
            if time.monotonic() >= end:
                raise TimeoutError(stats)
            time.sleep(.04)

    def ready(self):
        ticks = int(Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19])
        return self.wait(lambda s: s["state"] == 2 and s["target_state"] == 3
                         and s["target_pid"] == os.getpid() and s["target_start_ticks"] == ticks
                         and s["adaptation_method"] == 3 and s["target_error"] == 0, 30)

    def stop(self):
        self.cmd("stop")
        stats = self.cmd("resume")
        assert stats["queued_events"] == stats["queued_bytes"] == 0
        return stats

    def _finish(self):
        try:
            self.proc.stdin.close()
            assert self.proc.wait(timeout=30) == 0
        finally:
            self.log.close()
            if self.links:
                for link, target in self.links.items():
                    if link.is_symlink() and os.readlink(link) == target:
                        link.unlink()
                self.view.rmdir()

    def close(self):
        try:
            stats = self.cmd("quit")
            assert stats["queued_events"] == stats["queued_bytes"] == 0
            assert stats["target_pid"] == 0
        finally:
            self._finish()

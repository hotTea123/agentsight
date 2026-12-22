"""FT-07 configuration acceptance/rejection. Never start a configured collector."""
import errno
import json
import os

from host import save

OPEN = "AGENTSIGHT_SELECT_FILE_OPEN"
BASE = {"events": {OPEN: []}}


def run(h):
    out = h.out
    results = []
    num = 0

    def request(case, path, error):
        stats = h.cmd("set", path, -error)
        assert stats["state"] != 2
        results.append({"case": case, "path": path, **h.history[-1]})

    def check(case, data, error=errno.EINVAL):
        nonlocal num
        num += 1
        path = out / f"{case}-{num:03}.json"
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        request(case, h.visible(path), error)

    h.cmd("start", expected=-errno.EINVAL)
    request("001", None, errno.EINVAL)
    request("001", "", errno.EINVAL)
    request("002", "relative.json", errno.EINVAL)
    request("002", h.visible(out / "missing"), errno.ENOENT)
    request("002", h.visible(out), errno.EINVAL)
    fifo = out / "not-regular"
    os.mkfifo(fifo)
    request("002", h.visible(fifo), errno.EINVAL)
    denied = out / "denied.json"
    save(denied, BASE)
    denied.chmod(0)
    try:
        if not h.uid or os.access(denied, os.R_OK):
            raise RuntimeError("FT-07-002 requires a dedicated non-root host with real EACCES")
        request("002", h.visible(denied), errno.EACCES)
    finally:
        denied.chmod(0o600)
    for data in (b"", b"{", b"\xff"):
        check("002", data)
    check("003", {})
    for events in (None, {}, [OPEN], {OPEN: None}, {OPEN: 1}, {OPEN: [1]}):
        check("003", {"events": events})
    for events in ({OPEN: [], "unknown": []}, {"unknown": []}, {OPEN.lower(): []}, {OPEN + " ": []}):
        check("004", {"events": events})
    for events in (1, "1", {"1": []}, {"OPEN": []}, {"AGENTSIGHT_SELECT_ALL": []},
                   {"AGENTSIGHT_SELECT_DEFAULT": []}):
        check("005", {"events": events})
    event = json.dumps(BASE["events"]).encode()
    check("006", b'{"events":' + event + b',"events":' + event + b'}')
    check("006", b'{"events":{"' + OPEN.encode() + b'":[],"' + OPEN.encode() + b'":[]}}')
    check("006", {**BASE, "unknown": True})
    check("006", {**BASE, "queue_capacity": None})
    check("007", BASE, 0)
    check("007", dict(BASE, queue_capacity=0, max_queue_bytes=0, discovery_interval_ms=0, procfs_root=""), 0)
    for field, low, high in (("queue_capacity", 1, 65536), ("max_queue_bytes", 1024, 1073741824),
                             ("discovery_interval_ms", 100, 60000)):
        for v in (low, high, 0):
            check("008", {**BASE, field: v}, 0)
        for v in (high + 1, -1, 1.5, True, "1", None):
            check("008", {**BASE, field: v})
        if low > 1:
            check("008", {**BASE, field: low - 1})
    for path in ("/proc", "/", "/" + "a" * 4094):
        check("008", dict(BASE, procfs_root=path), 0)
    for path in ("relative", "/\0", "/" + "a" * 4095, None, 7, False, []):
        check("008", dict(BASE, procfs_root=path))
    raw = json.dumps(BASE).encode().ljust(65536, b" ")
    check("009", raw, 0)
    check("009", raw + b" ", errno.EFBIG)
    for rule in ("", "a\0b", "a**b", "***"):
        check("027", {"events": {OPEN: [rule]}})
        assert OPEN in h.history[-1]["error"] and "[0]" in h.history[-1]["error"]
    check("027", {"events": {OPEN: ["cache/", "cache/"]}}, 0)
    check("017", dict(BASE, procfs_root=h.visible(h.view)), 0)
    denied.chmod(0)
    try:
        request("017", h.visible(denied), errno.EACCES)
        assert h.history[-1]["stats"]["state"] == 1
        assert "cannot open configuration file" in h.history[-1]["error"]
    finally:
        denied.chmod(0o600)
    save(out / "config-checks.json", results)
    print(f"{len(results)} configuration checks. FT-07-007 effective defaults need matching Rust evidence.")

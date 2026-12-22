"""Offline component tests. No ICAgent, network exporter or global configuration."""
import argparse
import os
from pathlib import Path
import sys

from host import Host, digest, save


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("suite", choices=("config", "marker", "d002", "lifecycle", "context", "switch", "filters", "queue", "off"))
    p.add_argument("--out", type=Path, required=True, help="new private directory, short absolute path")
    p.add_argument("--host", type=Path, help="capture executable or wrapper accepting --control")
    p.add_argument("--marker", type=Path)
    p.add_argument("--exclusive", action="store_true", help="operator verified a dedicated isolated test node")
    p.add_argument("--host-proc-root", action="store_true",
                   help="host runs in a container sharing the worker's host PID namespace")
    args = p.parse_args()
    if not __debug__:
        p.error("do not use -O: this suite relies on assertions")
    if not args.out.is_absolute() or len(os.fsencode(args.out)) > 65:
        p.error("use a fresh absolute work path of at most 65 bytes")
    if (args.suite != "marker" or args.host) and not (args.host and args.host.is_absolute() and args.host.is_file()):
        p.error("provide --host /absolute/path/to/capture")
    if args.suite != "config" and not args.exclusive:
        p.error("verify isolated node, no other collector or worker, then specify --exclusive")
    if args.suite not in ("config", "off") and not (
        args.marker and args.marker.is_absolute() and args.marker.name == "libagentsight_tool_marker.so"
        and args.marker.is_file()
    ):
        p.error("provide --marker /absolute/path/to/libagentsight_tool_marker.so")
    if os.geteuid() == 0:
        p.error("use a dedicated non-root test account and a separate capture host for BPF permissions")
    os.umask(0o077)
    args.out.mkdir(mode=0o700)
    os.chdir(args.out)
    save(args.out / "run.json", {"suite": args.suite, "python": sys.version, "executable": sys.executable,
                                "pid": os.getpid(), "uid": os.geteuid(),
                                "files": {str(f): digest(f) for f in (args.host, args.marker) if f}})
    if args.suite == "marker":
        from marker_cases import run
        if not args.host:
            run(args)
            return
    elif args.suite == "config":
        from config_cases import run
    else:
        from worker import run
    host = Host(args)
    try:
        if args.suite == "config":
            run(host)
        elif args.suite == "marker":
            run(args, host)
        else:
            run(host, args)
    finally:
        host.close()


if __name__ == "__main__":
    main()

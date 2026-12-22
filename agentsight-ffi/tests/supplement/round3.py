"""Prepare a NEW 180-row review, or audit it. Never update the previous run."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import re
import shutil

DOCS = Path(__file__).resolve().parents[2] / "docs"
BOOK = "AgentSight-Span增强功能测试任务书.md"
STATES = ("通过", "失败", "未验证", "跳过", "待执行")
D002 = {f"FT-10-{i:03}" for i in (1, 2, 3, 7)}
REPORTED = D002 | {
    f"FT-{mod:02}-{i:03}"
    for mod, cases in ((1, [9]), (2, [10]), (4, [4]), (5, [6, 7, 8, 9, 10]),
                       (7, range(1, 29)), (8, [8, 10, 11]), (9, range(1, 6)), (11, range(1, 5)))
    for i in cases
}


def load(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    if len(rows) != 181 or any(len(r) != 5 for r in rows) or len({r[0] for r in rows[1:]}) != 180:
        raise ValueError(f"{path}: require 180 unique IDs and five columns")
    return rows


def state(row):
    text = row[4].strip()
    value = next((s for s in STATES if text.startswith(s) and not text[len(s):len(s) + 1].isalnum()), None)
    if not value or row[3] not in ("是", "否"):
        raise ValueError(f"{row[0]}: unknown state or execution flag")
    return value


def template():
    rows = load(DOCS / "test_results.csv")
    text = (DOCS / BOOK).read_text(encoding="utf-8")
    body = text.split("## 6. 用例清单\n", 1)[1].split("## 7. ", 1)[0]
    md = [[c.strip() for c in line.strip("|").split("|")] for line in body.splitlines()
          if re.match(r"^\| FT-\d{2}-\d{3} \|", line)]
    if md != rows[1:] or any(r[3:] != ["否", "待执行"] for r in md):
        raise ValueError("Section 6 and template differ")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--new", type=Path)
    parser.add_argument("--audit", type=Path)
    parser.add_argument("--final", action="store_true")
    args = parser.parse_args()
    rows = template()
    if args.audit:
        if args.previous or args.new:
            parser.error("audit is read-only")
        data = load(args.audit)
        if data[0] != rows[0] or [r[:3] for r in data[1:]] != [r[:3] for r in rows[1:]]:
            raise ValueError("IDs, order or fixed columns changed")
        counts = Counter(state(r) for r in data[1:])
        print(dict(counts), dict(Counter(r[3] for r in data[1:])))
        for r in data[1:]:
            s = state(r)
            if ((s in ("跳过", "待执行") and r[3] != "否")
                    or (s in ("通过", "失败") and r[3] != "是")
                    or (args.final and (s == "待执行" or not r[4].strip()[len(s):].strip(" ，。,:：")))):
                raise ValueError(f"{r[0]}: incomplete or incoherent result")
        return
    if not args.previous or not args.new or args.final:
        parser.error("use --previous RUN2/test_results.csv --new RUN3, or --audit CSV [--final]")
    old = load(args.previous)
    prior = {r[0]: r for r in old[1:]}
    if old[0] != rows[0] or prior.keys() != {r[0] for r in rows[1:]}:
        raise ValueError("unexpected prior header/IDs, reconcile in a private copy")
    todo = {k for k, r in prior.items() if state(r) != "通过" or r[3] != "是"}
    report = {
        "previous": str(args.previous.resolve()),
        "previous_sha256": hashlib.sha256(args.previous.read_bytes()).hexdigest(),
        "previous_counts": dict(Counter(state(r) for r in prior.values())),
        "non_pass": sorted(todo), "report_only": sorted(REPORTED - todo),
        "csv_only": sorted(todo - REPORTED), "mandatory_d002": sorted(D002),
        "review_or_retest": sorted(todo | REPORTED),
        "prior_pass_review": sorted(prior.keys() - (todo | REPORTED)),
        "changed_criteria": [r[0] for r in rows[1:] if r[:3] != prior[r[0]][:3]],
    }
    if args.previous.resolve().parent in args.new.resolve().parents:
        parser.error("use a sibling of the previous run")
    args.new.mkdir(mode=0o700)
    for name in (BOOK, "test_results.csv", "HANDOFF.md"):
        shutil.copyfile(DOCS / name, args.new / name)
    (args.new / BOOK).chmod(0o400)
    (args.new / "reconcile.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(report["previous_counts"], "non_pass", len(todo), "review_or_retest", len(todo | REPORTED))
    print("report_only", report["report_only"], "csv_only", report["csv_only"])


if __name__ == "__main__":
    main()

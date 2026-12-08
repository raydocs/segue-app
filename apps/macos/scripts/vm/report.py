#!/usr/bin/env python3
"""Append AI-lock matrix rows to one JSON document. Evidence is stdin."""

import datetime
import json
import os
import sys


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def save(path, document):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")
    os.replace(temporary, path)


def count_fails(document):
    """How many rows have result FAIL. SKIP, PASS, DRY-RUN, and PREPARED are not fails."""
    rows = document.get("rows") or []
    total = 0
    for row in rows:
        if isinstance(row, dict) and row.get("result") == "FAIL":
            total += 1
    return total


def dump_text(path):
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    if text and not text.endswith("\n"):
        text += "\n"
    return "BEGIN-MATRIX-JSON\n" + text + "END-MATRIX-JSON\n"


def main(argv):
    if len(argv) < 2:
        return 2
    command = argv[1]
    if command == "init":
        if len(argv) != 9:
            return 2
        path, dry_run, phase, hv, core_rev, app_rev, host_kind = argv[2:9]
        document = {
            "version": 1,
            "dry_run": dry_run == "1",
            "phase": phase,
            "host_kind": host_kind,
            "hv_vmm_present": hv,
            "core_rev": core_rev,
            "app_rev": app_rev,
            "started_at": utc_now(),
            "rows": [],
        }
        save(path, document)
        return 0
    if command == "add":
        if len(argv) not in (5, 6):
            return 2
        path, name, result = argv[2:5]
        blocked_by = argv[5] if len(argv) == 6 else ""
        evidence = sys.stdin.read()
        if len(evidence) > 8000:
            evidence = evidence[:8000] + "\n...truncated\n"
        row = {
            "name": name,
            "result": result,
            "evidence": evidence.rstrip("\n"),
        }
        if blocked_by:
            # The arm step whose failure removed this row's precondition.
            # A blocked row still counts as a FAIL.
            row["blocked_by"] = blocked_by
        document = load(path)
        document["rows"].append(row)
        document["updated_at"] = utc_now()
        save(path, document)
        return 0
    if command == "fails":
        if len(argv) != 3:
            return 2
        print(count_fails(load(argv[2])))
        return 0
    if command == "verdict":
        # verdict <path> <row>...: 0 only when the JSON reads back, every
        # named row is in it, and no row is FAIL. A row that exits before
        # recording, or a JSON that was never written, is not a pass.
        if len(argv) < 4:
            return 2
        try:
            document = load(argv[2])
        except (OSError, ValueError):
            print("verdict: cannot read %s" % argv[2])
            return 1
        rows = [row for row in document.get("rows") or [] if isinstance(row, dict)]
        recorded = {row.get("name") for row in rows}
        missing = [name for name in argv[3:] if name not in recorded]
        fails = count_fails(document)
        if missing:
            print("verdict: rows never recorded: %s" % " ".join(missing))
        if fails:
            print("verdict: %d FAIL rows" % fails)
        return 1 if missing or fails else 0
    if command == "dump":
        if len(argv) != 3:
            return 2
        sys.stdout.write(dump_text(argv[2]))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

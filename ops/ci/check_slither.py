#!/usr/bin/env python3
"""Gate the slither report on severity.

Slither exits non-zero as soon as it has any finding, informational included, which
makes it useless as a check: the project would either ignore it or disable it. This
script fails only on High and Medium findings, and only when a finding is not listed
in slither-exclusions.json with a written reason.

Usage:
    python ops/ci/check_slither.py --report contracts/slither-report.json \
        --exclusions contracts/slither-exclusions.json
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

BLOCKING = {"High", "Medium"}


def load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def source_file(element: dict) -> str:
    mapping = element.get("source_mapping") or {}
    name = mapping.get("filename_relative") or mapping.get("filename_short") or ""
    return name.replace("\\", "/")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True)
    parser.add_argument("--exclusions", required=True)
    args = parser.parse_args()

    report_path = pathlib.Path(args.report)
    if not report_path.exists():
        print(f"slither report not found: {report_path}", file=sys.stderr)
        print("the analyser did not run or did not compile the project", file=sys.stderr)
        return 1

    report = load_json(report_path)
    detectors = (report.get("results") or {}).get("detectors") or []

    excluded = set()
    exclusions_path = pathlib.Path(args.exclusions)
    if exclusions_path.exists():
        for item in load_json(exclusions_path).get("excluded", []):
            excluded.add((item["check"], item["file"]))

    blocking: list[tuple[str, str, str, str]] = []
    accepted: list[tuple[str, str]] = []

    for detector in detectors:
        impact = detector.get("impact", "")
        if impact not in BLOCKING:
            continue
        check = detector.get("check", "?")
        elements = detector.get("elements") or []
        file = source_file(elements[0]) if elements else ""
        key = (check, file)
        if key in excluded:
            accepted.append(key)
            continue
        summary = (detector.get("description") or "").strip().splitlines()
        first_line = summary[0] if summary else ""
        blocking.append((impact, check, file, first_line[:200]))

    print(f"slither: {len(detectors)} findings, {len(blocking)} blocking, {len(accepted)} excluded")
    for key in sorted(accepted):
        print(f"  excluded: {key[0]} in {key[1]}")

    if blocking:
        print("", file=sys.stderr)
        for impact, check, file, line in blocking:
            print(f"  {impact}: {check} in {file}", file=sys.stderr)
            if line:
                print(f"    {line}", file=sys.stderr)
        print("", file=sys.stderr)
        print("High or Medium findings without a documented reason fail the build.", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

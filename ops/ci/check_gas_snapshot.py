#!/usr/bin/env python3
"""Fail CI when Foundry test gas usage regresses beyond the allowed threshold.

Foundry's built-in `forge snapshot --check --tolerance N` fails symmetrically on
both gas increases and gas optimizations (`delta < -N%`), and exits on any newly
added test. This gate parses standard `.gas-snapshot` files produced by
`forge snapshot`, fails only when an existing test regresses above
`--max-regression-pct` (default: 5.0%) or disappears from the suite, and reports
optimizations (`delta < 0`) cleanly without blocking PRs.

Usage:
    python ops/ci/check_gas_snapshot.py \
        --baseline contracts/.gas-snapshot \
        --current contracts/.gas-snapshot.current \
        --max-regression-pct 5.0
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

UNIT_RE = re.compile(r"^(.+?)\s+\(gas:\s+(\d+)\)$")
FUZZ_RE = re.compile(r"^(.+?)\s+\(runs:\s+\d+,\s+[μ\u03bc]:\s+(\d+),\s+~:\s+\d+\)$")
INVARIANT_RE = re.compile(r"^(.+?)\s+\(runs:\s+\d+,\s+calls:\s+\d+,\s+reverts:\s+\d+\)$")


def parse_snapshot(path: pathlib.Path) -> tuple[dict[str, int], set[str]]:
    """Parse a Foundry gas snapshot file into `{test_name: gas}` and non-gas invariants."""
    if not path.exists():
        raise FileNotFoundError(f"snapshot file not found: {path}")

    entries: dict[str, int] = {}
    invariants: set[str] = set()

    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue

        unit_match = UNIT_RE.match(line)
        if unit_match:
            name, gas_str = unit_match.groups()
            if name in entries or name in invariants:
                raise ValueError(f"{path}:{lineno}: duplicate snapshot entry {name!r}")
            entries[name] = int(gas_str)
            continue

        fuzz_match = FUZZ_RE.match(line)
        if fuzz_match:
            name, mean_str = fuzz_match.groups()
            if name in entries or name in invariants:
                raise ValueError(f"{path}:{lineno}: duplicate snapshot entry {name!r}")
            entries[name] = int(mean_str)
            continue

        inv_match = INVARIANT_RE.match(line)
        if inv_match:
            name = inv_match.group(1)
            if name in entries or name in invariants:
                raise ValueError(f"{path}:{lineno}: duplicate snapshot entry {name!r}")
            invariants.add(name)
            continue

        raise ValueError(f"{path}:{lineno}: unrecognised snapshot line: {line}")

    return entries, invariants


def pct_delta(baseline: int, current: int) -> float:
    """Compute percentage gas change relative to baseline."""
    delta = current - baseline
    if baseline == 0:
        return 0.0 if delta == 0 else float("inf")
    return (delta * 100.0) / baseline


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="contracts/.gas-snapshot", help="committed baseline snapshot")
    parser.add_argument("--current", required=True, help="fresh snapshot produced in the current run")
    parser.add_argument(
        "--max-regression-pct",
        type=float,
        default=5.0,
        help="maximum allowed gas increase percentage before failing",
    )
    args = parser.parse_args()

    if args.max_regression_pct < 0:
        print("--max-regression-pct must be non-negative", file=sys.stderr)
        return 2

    try:
        baseline, _ = parse_snapshot(pathlib.Path(args.baseline))
        current, cur_invariants = parse_snapshot(pathlib.Path(args.current))
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not baseline:
        print(f"baseline snapshot is empty: {args.baseline}", file=sys.stderr)
        return 1

    missing: list[str] = []
    unchanged = 0
    changed_rows: list[tuple[str, int, int, int, float, str]] = []
    regressions = 0
    within_budget = 0
    improvements = 0

    for name in sorted(baseline):
        base_gas = baseline[name]
        if name not in current:
            missing.append(name)
            continue
        cur_gas = current[name]
        if cur_gas == base_gas:
            unchanged += 1
            continue

        delta = cur_gas - base_gas
        pct = pct_delta(base_gas, cur_gas)
        if delta < 0:
            verdict = "improved"
            improvements += 1
        elif pct > args.max_regression_pct:
            verdict = "FAIL"
            regressions += 1
        else:
            verdict = "ok"
            within_budget += 1
        changed_rows.append((name, base_gas, cur_gas, delta, pct, verdict))

    added = sorted(name for name in current if name not in baseline)

    if changed_rows:
        print(f"{'test':<68} {'base':>10} {'current':>10} {'delta':>10} {'pct':>8}  {'verdict'}")
        for name, base_gas, cur_gas, delta, pct, verdict in sorted(
            changed_rows, key=lambda row: row[4], reverse=True
        ):
            pct_str = "+inf%" if pct == float("inf") else f"{pct:+.2f}%"
            print(f"{name:<68} {base_gas:>10} {cur_gas:>10} {delta:>+10} {pct_str:>8}  {verdict}")
        print("")

    print(
        f"gas-snapshot: {len(baseline)} baseline, {unchanged} unchanged, "
        f"{within_budget} within +{args.max_regression_pct:.1f}%, {improvements} improved, "
        f"{regressions} regressed, {len(missing)} missing, {len(added)} new"
        + (f", {len(cur_invariants)} invariant skipped" if cur_invariants else "")
    )

    if added:
        print(f"note: {len(added)} new test(s) not in {args.baseline}; refresh snapshot when ready:")
        for name in added:
            print(f"  + {name} (gas: {current[name]})")

    if missing:
        print("", file=sys.stderr)
        print("tests present in baseline are missing from the current run:", file=sys.stderr)
        for name in missing:
            print(f"  - {name}", file=sys.stderr)

    if regressions:
        print(
            f"\n{regressions} test(s) exceeded the +{args.max_regression_pct:.1f}% gas regression limit",
            file=sys.stderr,
        )

    return 1 if (regressions or missing) else 0


if __name__ == "__main__":
    sys.exit(main())

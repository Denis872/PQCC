#!/usr/bin/env python3
"""Fail when a compiled Stylus contract exceeds the compressed size limit.

Arbitrum Stylus limits a contract to 24 KB compressed and 128 KB uncompressed.
The CI gate is stricter than the chain limit on purpose: 22 KB leaves room for
toolchain drift before a build silently becomes undeployable.

Usage:
    python verifier/size_gate.py --limit 22528 --root verifier/target/wasm32-unknown-unknown/release
"""

import argparse
import os
import sys

try:
    import brotli
except ImportError:  # pragma: no cover - the message is the point
    print("brotli is required: pip install brotli")
    sys.exit(2)

DEFAULT_LIMIT = 22 * 1024


def collect(root, files):
    found = list(files)
    if root:
        for dirpath, _dirnames, filenames in os.walk(root):
            # Cargo keeps copies of each artifact: under build/<crate>/<hash>/out and,
            # on toolchains that still emit it, under release/deps. Counting them all
            # would report every contract three times.
            parts = dirpath.split(os.sep)
            if "build" in parts or "deps" in parts:
                continue
            for name in filenames:
                if name.endswith(".wasm") and not name.endswith(".opt.wasm"):
                    found.append(os.path.join(dirpath, name))
    return sorted(set(os.path.normpath(path) for path in found))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", help="explicit .wasm files")
    parser.add_argument("--root", help="directory scanned recursively for .wasm files")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help="compressed size limit in bytes")
    args = parser.parse_args()

    artifacts = collect(args.root, args.files)
    if not artifacts:
        print("no wasm artifacts found; size gate skipped")
        return 0

    failures = 0
    print("%-52s %10s %10s %8s" % ("artifact", "raw bytes", "brotli", "verdict"))
    for path in artifacts:
        if not os.path.exists(path):
            print("%-52s %10s %10s %8s" % (path, "-", "-", "missing"))
            failures += 1
            continue
        with open(path, "rb") as handle:
            raw = handle.read()
        compressed = len(brotli.compress(raw, quality=11))
        verdict = "ok"
        if compressed > args.limit:
            verdict = "FAIL"
            failures += 1
        print("%-52s %10d %10d %8s" % (os.path.relpath(path), len(raw), compressed, verdict))

    print("\nlimit: %d bytes compressed (%d bytes of headroom below 24 KB)" % (args.limit, 24 * 1024 - args.limit))
    if failures:
        print("%d artifact(s) failed the size gate" % failures)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

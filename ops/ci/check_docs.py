#!/usr/bin/env python3
"""Check relative links and markdown tables across the repository.

Fails on:
  - a relative link that points to a missing file;
  - a markdown table whose rows do not have the same number of columns as the header.

External links (http, mailto and other schemes) are not fetched: CI must not depend
on the network of a third-party site.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# "lib" holds vendored third-party code (forge-std); its own docs are not ours to lint.
SKIP_DIRS = {".git", "node_modules", "target", "out", "cache", "dist", "__pycache__", ".venv", "lib"}

LINK = re.compile(r"\]\(([^)\s]+)\)")
FENCE = re.compile(r"^\s*(```|~~~)")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
SEPARATOR = re.compile(r"^\|[\s:\-|]+\|$")
PIPE = re.compile(r"(?<!\\)\|")


def markdown_lines(path):
    """Yield (line_number, line) with fenced code blocks blanked out."""
    inside = False
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if FENCE.match(line):
                inside = not inside
                yield number, ""
                continue
            yield number, "" if inside else line.rstrip("\n")


def check_links(path, rel):
    errors = []
    base = os.path.dirname(path)
    for number, line in markdown_lines(path):
        if not line:
            continue
        for match in LINK.finditer(line):
            target = match.group(1)
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            target = target.split("#", 1)[0]
            if not target or SCHEME.match(target) or target.startswith("//"):
                continue
            resolved = os.path.normpath(os.path.join(base, target))
            if not os.path.exists(resolved):
                errors.append("%s:%d: broken link to %s" % (rel, number, target))
    return errors


def check_tables(path, rel):
    errors = []
    rows = [(number, line) for number, line in markdown_lines(path) if line.startswith("|")]
    index = 0
    while index < len(rows):
        start = index
        block = []
        while index < len(rows) and (not block or rows[index][0] == block[-1][0] + 1):
            block.append(rows[index])
            index += 1
        if len(block) < 2:
            continue
        header_number, header = block[0]
        separator_number, separator = block[1]
        if not SEPARATOR.match(separator.strip()):
            continue
        expected = len(PIPE.findall(header))
        for number, line in block[2:]:
            found = len(PIPE.findall(line))
            if found != expected:
                errors.append(
                    "%s:%d: table has %d columns, header at line %d has %d"
                    % (rel, number, found, header_number, expected)
                )
    return errors


def main():
    errors = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if not name.endswith(".md"):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, ROOT)
            errors.extend(check_links(path, rel))
            errors.extend(check_tables(path, rel))

    if errors:
        for error in errors:
            print(error)
        print("\n%d problem(s) in markdown files" % len(errors))
        return 1

    print("markdown links and tables: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())

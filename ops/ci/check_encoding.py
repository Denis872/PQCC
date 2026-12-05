#!/usr/bin/env python3
"""Reject byte-order marks and invalid UTF-8 in text files.

A BOM is invisible in most editors and breaks parsers that do not expect it: the
TOML parser in cargo-stylus refused a manifest that started with one. PowerShell's
`Set-Content -Encoding utf8` adds a BOM on Windows, so the check exists to catch
that class of mistake before a deployment does.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SKIP_DIRS = {".git", "node_modules", "target", "out", "cache", "dist", "__pycache__", ".venv"}

TEXT_EXTENSIONS = {
    ".toml",
    ".rs",
    ".md",
    ".py",
    ".yml",
    ".yaml",
    ".json",
    ".csv",
    ".txt",
    ".sh",
    ".ps1",
    ".xml",
    ".svg",
    ".html",
    ".css",
    ".js",
}

TEXT_FILENAMES = {
    "LICENSE",
    "NOTICE",
    "CODEOWNERS",
    ".gitignore",
    ".gitattributes",
    ".editorconfig",
}

BOM = b"\xef\xbb\xbf"


def main():
    problems = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            extension = os.path.splitext(name)[1].lower()
            if extension not in TEXT_EXTENSIONS and name not in TEXT_FILENAMES:
                continue
            path = os.path.join(dirpath, name)
            with open(path, "rb") as handle:
                data = handle.read()
            rel = os.path.relpath(path, ROOT)
            if data.startswith(BOM):
                problems.append("%s: starts with a UTF-8 BOM" % rel)
                continue
            try:
                data.decode("utf-8")
            except UnicodeDecodeError as error:
                problems.append("%s: not valid UTF-8 (%s)" % (rel, error))

    if problems:
        for problem in problems:
            print(problem)
        print("\n%d file(s) with encoding problems" % len(problems))
        return 1

    print("text encoding: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Validate GitHub workflow files without network access.

Checks that every YAML file under .github/workflows parses, declares a name, a
trigger and jobs, and that each job has a runner and well-formed step references.
"""

import glob
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
USES = re.compile(r"^(\./|docker://|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*@[A-Za-z0-9_.-]+$)")

# A version in a uses reference resolves against the action repository, not the
# toolchain registry: dtolnay/rust-toolchain@1.100.1 fails before any job starts.
USES_TOOLCHAIN_REF = re.compile(r"^dtolnay/rust-toolchain@")
VERSION_REF = re.compile(r"^\d+\.\d+\.\d+$")

# job-level `if` runs before the steps exist and cannot read their outputs:
# hashFiles, steps and env are only available inside a step.
JOB_IF_FORBIDDEN = ("hashFiles(", "steps.", "env.")


def fail(errors, message):
    errors.append(message)


def duplicate_keys(node, rel, errors):
    """PyYAML keeps the last duplicate key silently; GitHub rejects the file."""
    if isinstance(node, yaml.MappingNode):
        seen = set()
        for key_node, value_node in node.value:
            key = key_node.value
            if key in seen:
                errors.append(
                    "%s:%d: duplicate key %r in one mapping"
                    % (rel, key_node.start_mark.line + 1, key)
                )
            seen.add(key)
            duplicate_keys(value_node, rel, errors)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            duplicate_keys(item, rel, errors)


def check_workflow(path, rel):
    errors = []
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    try:
        tree = yaml.compose(text)
        document = yaml.safe_load(text)
    except Exception as exc:
        return ["%s: cannot parse: %s" % (rel, exc)]

    if tree is not None:
        duplicate_keys(tree, rel, errors)

    if not isinstance(document, dict):
        return ["%s: workflow is not a mapping" % rel]

    # PyYAML implements YAML 1.1, where the bare key `on` is parsed as boolean
    # True. GitHub reads it as the string "on", so accept both spellings.
    for key in ("name", "jobs"):
        if key not in document:
            fail(errors, "%s: missing key %r" % (rel, key))
    if "on" not in document and True not in document:
        fail(errors, "%s: missing key 'on'" % rel)

    jobs = document.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        fail(errors, "%s: no jobs" % rel)
        return errors

    for name, job in jobs.items():
        where = "%s: job %r" % (rel, name)
        if not isinstance(job, dict):
            fail(errors, "%s is not a mapping" % where)
            continue
        if "runs-on" not in job and "uses" not in job:
            fail(errors, "%s has neither runs-on nor uses" % where)

        condition = job.get("if")
        if condition is not None:
            rendered = str(condition)
            for token in JOB_IF_FORBIDDEN:
                if token in rendered:
                    fail(
                        errors,
                        "%s: job-level if uses %r, which is not available outside a step"
                        % (where, token.rstrip("(.")),
                    )
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            fail(errors, "%s steps is not a list" % where)
            continue
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                fail(errors, "%s step %d is not a mapping" % (where, index))
                continue
            uses = step.get("uses")
            if uses and not USES.match(str(uses)):
                fail(errors, "%s step %d uses malformed reference %r" % (where, index, uses))
            if uses and "run" in step:
                fail(errors, "%s step %d has both uses and run" % (where, index))
            if not uses and "run" not in step:
                fail(errors, "%s step %d has neither uses nor run" % (where, index))
            if uses and USES.match(str(uses)):
                reference = str(uses).rsplit("@", 1)[-1]
                if USES_TOOLCHAIN_REF.match(str(uses)) and VERSION_REF.match(reference):
                    fail(
                        errors,
                        "%s step %d: dtolnay/rust-toolchain takes a toolchain name in the "
                        "ref, not a version; pass the version through with.toolchain" % (where, index),
                    )
    return errors


def main():
    errors = []
    paths = sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml")) + glob.glob(os.path.join(WORKFLOWS, "*.yaml")))
    if not paths:
        errors.append(".github/workflows: no workflow files found")

    for path in paths:
        rel = os.path.relpath(path, ROOT)
        errors.extend(check_workflow(path, rel))

    dependabot = os.path.join(ROOT, ".github", "dependabot.yml")
    if os.path.exists(dependabot):
        try:
            with open(dependabot, encoding="utf-8") as handle:
                config = yaml.safe_load(handle)
            if config.get("version") != 2:
                fail(errors, ".github/dependabot.yml: version must be 2")
            for entry in config.get("updates") or []:
                if "package-ecosystem" not in entry or "directory" not in entry:
                    fail(errors, ".github/dependabot.yml: entry without package-ecosystem or directory")
        except Exception as exc:
            fail(errors, ".github/dependabot.yml: cannot parse: %s" % exc)

    if errors:
        for error in errors:
            print(error)
        print("\n%d problem(s) in workflow files" % len(errors))
        return 1

    print("workflows: %d file(s) ok" % len(paths))
    return 0


if __name__ == "__main__":
    sys.exit(main())

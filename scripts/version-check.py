#!/usr/bin/env python3
"""Fail when the program changed since BASE and VERSION did not go up.

    python scripts/version-check.py BASE

CI runs it for every push and pull request. Documentation and tests need no new version.
"""

import re
import subprocess
import sys


PROGRAM = re.compile(r"(?:cmd|internal|bin|scripts/lib)/|scripts/[^/]+\.ps1$|(?:go\.mod|go\.sum|config\.example\.yaml)$")
TEST = re.compile(r"_test\.go$|/testdata/|^internal/e2e/")


class VersionError(Exception):
    pass


def program_files(paths):
    return [p for p in paths if PROGRAM.match(p) and not TEST.search(p)]


def numbers(text):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?", text)
    if not match:
        raise VersionError(f"VERSION {text!r} is not MAJOR.MINOR.PATCH[-pre]")
    return tuple(map(int, match.groups()))


def git(*args):
    return subprocess.run(["git", *args], stdout=subprocess.PIPE, check=True).stdout.decode("utf-8", "replace")


def check(base):
    known = subprocess.run(["git", "rev-parse", "-q", "--verify", "--end-of-options", base + "^{commit}"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if known.returncode:   # a new branch or a rewritten one
        print("::warning::version not checked: the previous commit is not available")
        return
    old, new = (git("show", f"{rev}:VERSION").strip() for rev in (base, "HEAD"))
    if numbers(new) < numbers(old):
        raise VersionError(f"VERSION went down from {old} to {new}")
    files = program_files(git("diff", "--name-only", "--no-renames", "-z", base, "HEAD").split("\0"))
    if files and new == old:
        raise VersionError(f"{len(files)} program file(s) changed, for example {files[0]}, "
                           f"but VERSION is still {old}: raise it")
    print(f"VERSION {old} -> {new}, {len(files)} program file(s) changed")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: version-check.py BASE")
    try:
        check(sys.argv[1])
    except VersionError as exc:
        sys.exit(f"::error::{exc}")

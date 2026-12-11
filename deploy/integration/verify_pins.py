#!/usr/bin/env python3
"""Verify the upstream checkouts against deploy/integration/pins.lock.

For every pin, in the directory clone_upstreams.sh created:

1. HEAD must be exactly the pinned commit (full SHA-1).
2. The licence evidence is read from the commit object with
   ``git show <commit>:<path>``, never from the working tree, and checked
   with `pins.check_licence_file` or `pins.check_statement`.
3. A statement-only pin must also have its owner copy under
   ``third_party/licences/<repo-name>.txt`` naming the same commit.

Every problem is reported; the exit status is 1 if there is any, 2 for a
malformed lock. Nothing is fetched: run clone_upstreams.sh first.

Usage: verify_pins.py <checkout-root> [--lock PATH]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pins
import scoped_checkout

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOCK = Path(__file__).resolve().with_name("pins.lock")
GIT_TIMEOUT_S = 60


def git(checkout: Path, *args: str) -> bytes:
    """Run git in `checkout` and return stdout bytes; raise on failure."""
    done = subprocess.run(["git", "-C", str(checkout), *args], capture_output=True,
                          timeout=GIT_TIMEOUT_S, check=False)
    if done.returncode != 0:
        raise RuntimeError(done.stderr.decode("utf-8", errors="replace").strip())
    return done.stdout


def verify_one(pin: pins.Pin, root: Path, owner_copies: Path) -> list[str]:
    """Return every mismatch between one pin and its checkout."""
    checkout = root / pin.checkout_dir
    if not (checkout / ".git").exists():
        return [f"{pin.repo}: no checkout at {checkout}"]
    try:
        head = git(checkout, "rev-parse", "HEAD").decode().strip()
    except RuntimeError as exc:
        return [f"{pin.repo}: rev-parse failed: {exc}"]
    if head != pin.commit:
        return [f"{pin.repo}: HEAD {head} != pinned {pin.commit}"]
    if pin.repo in scoped_checkout.SCOPES:
        try:
            scoped_checkout.verify(checkout, pin.commit, scoped_checkout.SCOPES[pin.repo])
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return [f"{pin.repo}: invalid checkout scope: {exc}"]
    problems: list[str] = []
    for notice in pin.notices:
        try:
            data = git(checkout, "show", f"{pin.commit}:{notice.path}")
        except RuntimeError as exc:
            problems.append(f"{pin.repo}: {notice.path} missing at commit: {exc}")
        else:
            problems.extend(pins.check_licence_file(pin, data, notice))
    if pin.licence_path is not None:
        try:
            data = git(checkout, "show", f"{pin.commit}:{pin.licence_path}")
        except RuntimeError as exc:
            return problems + [f"{pin.repo}: {pin.licence_path} missing at commit: {exc}"]
        return problems + pins.check_licence_file(pin, data)
    assert pin.statement_path is not None and pin.statement is not None
    try:
        data = git(checkout, "show", f"{pin.commit}:{pin.statement_path}")
    except RuntimeError as exc:
        return problems + [f"{pin.repo}: {pin.statement_path} missing at commit: {exc}"]
    problems.extend(pins.check_statement(pin, data))
    copy = owner_copies / f"{pin.repo.split('/')[1]}.txt"
    if not copy.is_file():
        problems.append(f"{pin.repo}: owner copy {copy} missing")
    else:
        text = copy.read_text(encoding="utf-8")
        if pin.commit not in text or pins.check_statement(pin, text.encode()):
            problems.append(f"{pin.repo}: owner copy {copy} lacks the commit or the statement")
    return problems


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root", type=Path, help="directory clone_upstreams.sh cloned into")
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--licences", type=Path, default=REPO_ROOT / "third_party" / "licences")
    args = parser.parse_args(argv)
    try:
        lock = pins.parse_lock(json.loads(args.lock.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, pins.PinError) as exc:
        print(f"invalid lock {args.lock}: {exc}", file=sys.stderr)
        return 2
    problems: list[str] = []
    for pin in lock:
        found = verify_one(pin, args.root, args.licences)
        problems.extend(found)
        print(f"{'FAIL' if found else 'ok  '} {pin.repo} @ {pin.commit[:12]} {pin.spdx}")
    print(f"pins={len(lock)} verified={len(lock) - len({p.split(':')[0] for p in problems})} "
          f"problems={len(problems)}")
    for p in problems:
        print(f"  {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

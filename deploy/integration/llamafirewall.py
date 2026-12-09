"""Materialize only PurpleLlama's MIT-licensed LlamaFirewall directory."""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

URL = "https://github.com/meta-llama/PurpleLlama"
PATTERN = "/LlamaFirewall/"


def git(path: Path, *args: str, trace: Path | None = None) -> str:
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_LAZY_FETCH": "1"}
    if trace is not None:
        env["GIT_TRACE_PACKET"] = str(trace.resolve())
    return subprocess.check_output(
        ["git", "-C", str(path), "-c", "protocol.version=2", *args],
        text=True, env=env, timeout=180,
    ).strip()


def licensed_blobs(path: Path, commit: str) -> set[str]:
    tree = git(path, "ls-tree", "-r", "--format=%(objecttype) %(objectname)",
               f"{commit}:LlamaFirewall")
    if not tree or any(not entry.startswith("blob ") for entry in tree.splitlines()):
        raise ValueError("unexpected entry in LlamaFirewall tree")
    return {entry.split()[1] for entry in tree.splitlines()}


def verify(path: Path, commit: str) -> None:
    """Check the worktree too: the right HEAD alone also matches a full clone."""
    if path.is_symlink() or {p.name for p in path.iterdir()} != {".git", "LlamaFirewall"}:
        raise ValueError("unexpected checkout contents; use a new destination")
    if not all((path / n).is_dir() and not (path / n).is_symlink()
               for n in (".git", "LlamaFirewall")):
        raise ValueError("invalid checkout directories")
    if git(path, "rev-parse", "HEAD") != commit:
        raise ValueError("checkout differs from pinned commit")
    if (git(path, "config", "--get", "remote.origin.url") != URL
            or git(path, "config", "--get", "remote.origin.partialclonefilter") != "blob:none"
            or git(path, "config", "--bool", "core.sparseCheckoutCone") != "false"
            or git(path, "sparse-checkout", "list") != PATTERN):
        raise ValueError("checkout lacks the pinned subtree restrictions")
    objects = git(path, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype) %(objectname)")
    present = {entry.split()[1] for entry in objects.splitlines() if entry.startswith("blob ")}
    if present != licensed_blobs(path, commit):
        raise ValueError("object store does not match the licensed subtree")
    if git(path, "status", "--porcelain", "--ignored", "--untracked-files=all"):
        raise ValueError("modified, untracked or ignored files in checkout")


def checkout(path: Path, commit: str) -> None:
    if re.fullmatch("[0-9a-f]{40}", commit) is None:
        raise ValueError("a full pinned Git commit is required")
    if path.exists() or path.is_symlink():
        verify(path, commit)
        return
    # Prepare next to the final directory. An interrupted fetch cannot publish a partial tree.
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        parent = Path(tmp)
        trace = parent / "capabilities"
        git(parent, "ls-remote", URL, "HEAD", trace=trace)
        if not re.search(r"< fetch=[^\n]*\bfilter\b", trace.read_text()):
            raise ValueError("upstream does not advertise filtered fetches")
        work = parent / "repo"
        git(parent, "init", "--quiet", "--template=", str(work.resolve()))
        git(work, "remote", "add", "origin", URL)
        git(work, "config", "remote.origin.promisor", "true")
        git(work, "config", "remote.origin.partialclonefilter", "blob:none")
        git(work, "sparse-checkout", "set", "--no-cone", PATTERN)
        git(work, "fetch", "--quiet", "--depth=1", "--no-tags", "--filter=blob:none",
            "origin", commit)
        # Git checkout can request root .gitignore or .gitattributes even in sparse mode.
        # Fetch the licensed blobs explicitly and keep lazy fetch disabled during checkout.
        git(work, "fetch", "--quiet", "--no-write-fetch-head", "--no-tags", "--filter=blob:none",
            "origin", *sorted(licensed_blobs(work, commit)))
        git(work, "checkout", "--quiet", "--detach", commit)
        verify(work, commit)
        work.rename(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    try:
        checkout(args.destination, args.commit)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"PurpleLlama checkout refused: {exc}")

"""Check out the permitted parts of mixed-licence upstreams at their pinned commits."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pins


@dataclass(frozen=True)
class Scope:
    repo: str
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()

    @property
    def url(self) -> str:
        return f"https://github.com/{self.repo}"

    @property
    def patterns(self) -> tuple[str, ...]:
        roots = tuple("/" + item for item in self.include) or ("/*",)
        return roots + tuple("!/" + item for item in self.exclude)


SCOPES = {s.repo: s for s in (
    Scope("meta-llama/PurpleLlama", ("LlamaFirewall/",)),
    Scope("harshgupta2125/Indpy", ("LICENSE", "indpy/")),
    Scope("Agent-Threat-Rule/agent-threat-rules", ("LICENSE", "rules/")),
    Scope("microsoft/agent-governance-toolkit", exclude=(
        "agent-governance-python/agent-compliance/docs/enterprise/",
        "agent-governance-typescript/agent-os-vscode/src/enterprise/",
    )),
)}


def git(path: Path, *args: str, trace: Path | None = None, stdin: str | None = None) -> str:
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_LAZY_FETCH": "1"}
    if trace is not None:
        env["GIT_TRACE_PACKET"] = str(trace.resolve())
    return subprocess.check_output(
        ["git", "-C", str(path), "-c", "protocol.version=2", *args],
        text=True, env=env, timeout=180, input=stdin,
    ).strip()


def licensed_files(path: Path, commit: str, scope: Scope) -> dict[str, str]:
    listing = git(path, "ls-tree", "-rz", commit, "--", *(s.rstrip("/") for s in scope.include))
    files: dict[str, str] = {}
    for entry in listing.split("\0"):
        if not entry:
            continue
        header, name = entry.split("\t", 1)
        if name.startswith(scope.exclude):
            continue
        _, kind, oid = header.split()
        if kind != "blob":
            raise ValueError(f"unexpected {kind} in approved paths")
        files[name] = oid
    if not files:
        raise ValueError("approved paths are empty")
    return files


def verify(path: Path, commit: str, scope: Scope) -> None:
    """Check the worktree too: the right HEAD alone also matches a full clone."""
    if path.is_symlink() or (path / ".git").is_symlink() or not (path / ".git").is_dir():
        raise ValueError("invalid checkout directory")
    if git(path, "rev-parse", "HEAD") != commit:
        raise ValueError("checkout differs from pinned commit")
    files = licensed_files(path, commit, scope)
    roots = {name.split("/", 1)[0] for name in files}
    if {p.name for p in path.iterdir()} != roots | {".git"}:
        raise ValueError("unexpected checkout contents; use a new destination")
    actual: set[str] = set()
    for directory, children, names in os.walk(path):
        parent = Path(directory)
        if parent == path:
            children.remove(".git")
        for child in children:
            if (parent / child).is_symlink():
                raise ValueError("unexpected directory symlink in checkout")
        actual.update((parent / name).relative_to(path).as_posix() for name in names)
    if actual != files.keys():
        raise ValueError("working tree does not match the licensed files")
    if (git(path, "config", "--get", "remote.origin.url") != scope.url
            or git(path, "config", "--get", "remote.origin.partialclonefilter") != "blob:none"
            or git(path, "config", "--bool", "core.sparseCheckoutCone") != "false"
            or git(path, "sparse-checkout", "list").splitlines() != list(scope.patterns)):
        raise ValueError("checkout lacks the pinned path restrictions")
    objects = git(path, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype) %(objectname)")
    present = {entry.split()[1] for entry in objects.splitlines() if entry.startswith("blob ")}
    if present != set(files.values()):
        raise ValueError("object store does not match the licensed files")
    if git(path, "status", "--porcelain", "--ignored", "--untracked-files=all"):
        raise ValueError("modified, untracked or ignored files in checkout")


def checkout(path: Path, commit: str, scope: Scope) -> None:
    if re.fullmatch("[0-9a-f]{40}", commit) is None:
        raise ValueError("a full pinned Git commit is required")
    if path.exists() or path.is_symlink():
        verify(path, commit, scope)
        return
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        parent = Path(tmp)
        trace = parent / "capabilities"
        git(parent, "ls-remote", scope.url, "HEAD", trace=trace)
        if not re.search(r"< fetch=[^\n]*\bfilter\b", trace.read_text()):
            raise ValueError("upstream does not advertise filtered fetches")
        work = parent / "repo"
        git(parent, "init", "--quiet", "--template=", str(work.resolve()))
        git(work, "remote", "add", "origin", scope.url)
        git(work, "config", "remote.origin.promisor", "true")
        git(work, "config", "remote.origin.partialclonefilter", "blob:none")
        git(work, "sparse-checkout", "set", "--no-cone", "--stdin",
            stdin="\n".join(scope.patterns) + "\n")
        git(work, "fetch", "--quiet", "--depth=1", "--no-tags", "--filter=blob:none",
            "origin", commit)
        # Even sparse checkout can request root metadata. Fetch the selected blobs
        # explicitly and keep automatic lazy fetch disabled, including on reuse.
        blobs = sorted(set(licensed_files(work, commit, scope).values()))
        for start in range(0, len(blobs), 512):
            git(work, "fetch", "--quiet", "--no-write-fetch-head", "--no-tags",
                "--filter=blob:none", "--stdin", "origin",
                stdin="\n".join(blobs[start:start + 512]) + "\n")
        git(work, "checkout", "--quiet", "--detach", commit)
        verify(work, commit, scope)
        work.rename(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("repo", choices=sorted(SCOPES))
    args = parser.parse_args()
    try:
        lock = pins.parse_lock(json.loads(Path(__file__).with_name("pins.lock").read_text()))
        pin = next(p for p in lock if p.repo == args.repo)
        checkout(args.destination / pin.checkout_dir, pin.commit, SCOPES[pin.repo])
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError) as exc:
        sys.exit(f"{args.repo} checkout refused: {exc}")

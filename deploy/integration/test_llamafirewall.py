"""Checkout boundary tests use empty, local synthetic repositories only."""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import llamafirewall
import pins
import verify_pins


@pytest.fixture
def source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    repo = tmp_path / "source"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for name in ("LlamaFirewall/LICENSE", "LlamaFirewall/src/module", "LICENSE", "ee/sample", ".gitignore", ".gitattributes"):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# synthetic root metadata" if name.startswith(".") else name)
    git = llamafirewall.git
    git(repo, "add", ".")
    git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-qm", "Licensed subtree and excluded markers")
    git(repo, "config", "uploadpack.allowFilter", "true")
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.{repo.as_uri()}.insteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", llamafirewall.URL)
    return repo, git(repo, "rev-parse", "HEAD")


def test_checkout_only_fetches_and_materializes_the_allowed_blobs(
    tmp_path: Path, source: tuple[Path, str],
) -> None:
    repo, commit = source
    dest = tmp_path / "result"
    llamafirewall.checkout(dest, commit)
    llamafirewall.checkout(dest, commit)
    assert {p.name for p in dest.iterdir()} == {".git", "LlamaFirewall"}
    assert (dest / "LlamaFirewall/LICENSE").read_text() == "LlamaFirewall/LICENSE"
    have = set(llamafirewall.git(dest, "cat-file", "--batch-all-objects",
                                 "--batch-check=%(objectname) %(objecttype)").splitlines())
    for excluded in ("LICENSE", "ee/sample", ".gitignore", ".gitattributes"):
        assert f"{llamafirewall.git(repo, 'rev-parse', 'HEAD:' + excluded)} blob" not in have


def test_refuses_ordinary_existing_clone_without_changing_it(
    tmp_path: Path, source: tuple[Path, str],
) -> None:
    repo, commit = source
    dest = tmp_path / "meta-llama__PurpleLlama"
    subprocess.run(["git", "clone", "-q", str(repo), str(dest)], check=True)
    with pytest.raises(ValueError, match="unexpected checkout"):
        llamafirewall.checkout(dest, commit)
    assert (dest / "ee/sample").exists()
    lock = pins.parse_lock(json.loads(Path(__file__).with_name("pins.lock").read_text()))
    pin = next(p for p in lock if p.repo == "meta-llama/PurpleLlama")
    problems = verify_pins.verify_one(replace(pin, commit=commit), tmp_path, tmp_path)
    assert len(problems) == 1 and "invalid checkout scope" in problems[0]


def test_refuses_dirty_scoped_checkout(tmp_path: Path, source: tuple[Path, str]) -> None:
    _, commit = source
    dest = tmp_path / "result"
    llamafirewall.checkout(dest, commit)
    (dest / "LlamaFirewall/LICENSE").write_text("changed")
    with pytest.raises(ValueError, match="modified"):
        llamafirewall.checkout(dest, commit)


def test_refuses_unfiltered_server_before_downloading(tmp_path: Path, source: tuple[Path, str]) -> None:
    repo, commit = source
    llamafirewall.git(repo, "config", "uploadpack.allowFilter", "false")
    dest = tmp_path / "result"
    with pytest.raises(ValueError, match="filtered fetches"):
        llamafirewall.checkout(dest, commit)
    assert not dest.exists()

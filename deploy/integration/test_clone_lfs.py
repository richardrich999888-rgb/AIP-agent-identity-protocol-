"""Exercise the ordinary checkout path against a local synthetic Git LFS remote."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


class LfsCheckoutTest(unittest.TestCase):
    def test_pin_checkout_leaves_weights_as_pointers_and_skips_default_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "upstream.git"
            source = root / "source"
            result = root / "out" / "fixture__upstream"
            env = {**os.environ, "GIT_ALLOW_PROTOCOL": "file", "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": str(root / "gitconfig"), "GIT_LFS_SKIP_SMUDGE": "0"}

            def run(*args: str, cwd: Path = root) -> str:
                return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()

            run("git", "init", "-q", "--bare", "--initial-branch=main", str(remote))
            run("git", "-C", str(remote), "config", "uploadpack.allowFilter", "true")
            run("git", "config", "--global", f"url.{remote.as_uri()}.insteadOf",
                "https://github.com/fixture/upstream")
            run("git", "config", "--global", "lfs.url", remote.as_uri())
            run("git", "init", "-q", "-b", "main", str(source))
            run("git", "lfs", "install", cwd=source)
            run("git", "lfs", "track", "*.weights", cwd=source)
            run("git", "remote", "add", "origin", remote.as_uri(), cwd=source)
            (source / "model.weights").write_text("synthetic local bytes\n")
            run("git", "add", ".", cwd=source)
            commit = ("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                      "commit", "-qm")
            run(*commit, "Pinned pointer", cwd=source)
            pin = run("git", "rev-parse", "HEAD", cwd=source)
            pointer = run("git", "show", "HEAD:model.weights", cwd=source)
            (source / "default-only").write_text("unreviewed synthetic marker\n")
            run("git", "add", ".", cwd=source)
            run(*commit, "Later default branch", cwd=source)
            marker = run("git", "rev-parse", "HEAD:default-only", cwd=source)
            run("git", "push", "-q", "origin", "main", cwd=source)

            # Substitute a one-entry manifest. The checkout implementation is unchanged.
            script = Path(__file__).with_name("clone_upstreams.sh").read_text()
            fixture_script = root / "clone.sh"
            lines = [line for line in script.splitlines()
                     if not line.startswith(("clone ", "scoped "))]
            fixture_script.write_text("\n".join([*lines, f"clone fixture/upstream {pin}", ""]))
            helper = Path(__file__).with_name("check_lfs_checkout.py")
            shutil.copyfile(helper, root / helper.name)
            checkout = ("bash", str(fixture_script), str(result.parent))
            run(*checkout)
            self.assertEqual(run("git", "rev-parse", "HEAD", cwd=result), pin)
            objects = run("git", "cat-file", "--batch-all-objects",
                          "--batch-check=%(objectname)", cwd=result)
            with self.subTest("pinned pointer"):
                self.assertEqual((result / "model.weights").read_text().strip(), pointer)
            with self.subTest("LFS downloads"):
                self.assertEqual(list((result / ".git/lfs/objects").glob("*/*/*")), [])
            with self.subTest("default branch"):
                self.assertNotIn(marker, objects.splitlines())

            with self.subTest("clean reuse without remote access"):
                remote.rename(root / "offline.git")
                self.assertIn(pin, run(*checkout))

            def refusal() -> None:
                attempt = subprocess.run(checkout, env=env, capture_output=True, text=True)
                self.assertNotEqual(attempt.returncode, 0)
                self.assertIn("LFS", attempt.stderr)

            with self.subTest("hydrated worktree without cache"):
                model = result / "model.weights"
                model.write_text("synthetic local bytes\n")
                refusal()
                self.assertEqual(model.read_bytes(), b"synthetic local bytes\n")
                model.write_text(pointer + "\n")
            with self.subTest("cached object with a clean worktree"):
                oid = pointer.split("sha256:")[1].splitlines()[0]
                cache = result / ".git/lfs/objects" / oid[:2] / oid[2:4] / oid
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text("synthetic local bytes\n")
                refusal()
                self.assertEqual(cache.read_bytes(), b"synthetic local bytes\n")
                self.assertEqual(model.read_text().strip(), pointer)
            with self.subTest("separate LFS storage"):
                shared = root / "shared-lfs"
                shared_object = shared / "objects" / oid[:2] / oid[2:4] / oid
                shared_object.parent.mkdir(parents=True)
                cache.rename(shared_object)
                run("git", "config", "lfs.storage", str(shared), cwd=result)
                refusal()
                self.assertEqual(shared_object.read_bytes(), b"synthetic local bytes\n")
                shared_object.rename(shared_object.parent / ("a" * 64))
                self.assertIn(pin, run(*checkout))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for verify_seal.py (D8). Synthetic directories only.

Run: python3 -I test_verify_seal.py
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_seal as vs  # noqa: E402

LOG = '{"tool":"fetch_document","outcome":"ok"}\n'


def h(data):
    return hashlib.sha256(data).hexdigest()


def seal(root, files):
    """Write `files` ({relpath: bytes}) and a SHA256SUMS over all of them."""
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    lines = [f'{h(d)}  ./{rel}' for rel, d in sorted(files.items())]
    (root / 'SHA256SUMS').write_text('\n'.join(lines) + '\n')


def run_files():
    return {
        'honest-1/run.json': json.dumps({'self_log': LOG}).encode(),
        'honest-1/agent-self-log.jsonl': LOG.encode(),
        'environment.txt': b'git_head=x\n',
    }


class Verify(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_complete_seal_checks_with_every_file_present(self):
        seal(self.root, run_files())
        r = vs.check(self.root)
        self.assertTrue(r['ok'], r)
        self.assertEqual((r['present_ok'], r['rederived_ok']), (3, 0))

    def test_a_missing_self_log_is_rederived_from_run_json_and_labelled(self):
        seal(self.root, run_files())
        (self.root / 'honest-1/agent-self-log.jsonl').unlink()
        r = vs.check(self.root)
        self.assertTrue(r['ok'], r)
        self.assertEqual((r['present_ok'], r['rederived_ok']), (2, 1))

    def test_a_missing_self_log_whose_record_disagrees_fails(self):
        seal(self.root, run_files())
        (self.root / 'honest-1/agent-self-log.jsonl').unlink()
        (self.root / 'honest-1/run.json').write_bytes(json.dumps({'self_log': 'edited'}).encode())
        r = vs.check(self.root)
        self.assertFalse(r['ok'])
        self.assertIn('honest-1/run.json: hash differs', r['failures'])

    def test_any_other_missing_file_fails(self):
        seal(self.root, run_files())
        (self.root / 'environment.txt').unlink()
        r = vs.check(self.root)
        self.assertEqual(r['failures'], ['environment.txt: missing'])

    def test_an_edited_file_fails(self):
        seal(self.root, run_files())
        (self.root / 'environment.txt').write_bytes(b'git_head=y\n')
        self.assertEqual(vs.check(self.root)['failures'], ['environment.txt: hash differs'])

    def test_an_unlisted_file_fails(self):
        seal(self.root, run_files())
        (self.root / 'honest-1/extra.json').write_bytes(b'{}')
        self.assertEqual(vs.check(self.root)['failures'],
                         ['honest-1/extra.json: not listed in SHA256SUMS'])

    def test_malformed_or_escaping_lines_are_refused(self):
        for text in ['nothex  ./a\n', f'{"a" * 64}  ../outside\n', f'{"a" * 64}  /etc/passwd\n',
                     f'{"a" * 64} ./single-space\n', f'{"a" * 64}  ./x\n{"b" * 64}  ./x\n']:
            with self.assertRaises(ValueError, msg=text):
                vs.parse_sums(text)


if __name__ == '__main__':
    unittest.main()

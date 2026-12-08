#!/usr/bin/env python3
"""Unit tests for warm_model.py (D7): no network, deterministic.

Run: python3 -I test_warm_model.py
"""

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import warm_model as wm  # noqa: E402

MODEL = 'qwen2.5:7b-instruct-q4_K_M'
DIGEST = '845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e'


class LoadRequest(unittest.TestCase):
    def test_body_loads_without_generating_and_is_byte_stable(self):
        body = wm.load_request(MODEL)
        self.assertEqual(body, wm.load_request(MODEL))
        self.assertEqual(json.loads(body), {'model': MODEL, 'prompt': '', 'stream': False,
                                            'keep_alive': wm.KEEP_ALIVE})

    def test_an_empty_or_oversized_tag_is_refused(self):
        for bad in ['', 'x' * 201, None, 7]:
            with self.assertRaises(ValueError):
                wm.load_request(bad)


class TagDigest(unittest.TestCase):
    def test_the_exact_tag_gives_its_digest(self):
        tags = {'models': [{'name': 'llama3.2:1b', 'digest': 'aa'},
                           {'name': MODEL, 'digest': DIGEST}]}
        self.assertEqual(wm.tag_digest(tags, MODEL), DIGEST)

    def test_missing_duplicate_or_digestless_tags_are_refused(self):
        for tags in [{'models': []},
                     {'models': [{'name': MODEL, 'digest': DIGEST}] * 2},
                     {'models': [{'name': MODEL}]},
                     {'models': [{'name': MODEL + ':other', 'digest': DIGEST}]},
                     {}]:
            with self.assertRaises(ValueError):
                wm.tag_digest(tags, MODEL)


class Resident(unittest.TestCase):
    def test_resident_needs_name_and_digest(self):
        ps = {'models': [{'name': MODEL, 'digest': DIGEST}]}
        self.assertTrue(wm.resident(ps, MODEL, DIGEST))
        self.assertFalse(wm.resident(ps, MODEL, 'ff' * 32), 'another build of the tag')
        self.assertFalse(wm.resident(ps, 'llama3.2:1b', DIGEST))
        self.assertFalse(wm.resident({'models': []}, MODEL, DIGEST))
        self.assertFalse(wm.resident({}, MODEL, DIGEST))
        self.assertFalse(wm.resident({'models': ['junk']}, MODEL, DIGEST))


class Endpoint(unittest.TestCase):
    def test_loopback_literals_are_accepted(self):
        self.assertEqual(wm.loopback_endpoint('127.0.0.1:11435'), '127.0.0.1:11435')

    def test_non_loopback_or_malformed_endpoints_are_refused(self):
        for bad in ['10.0.0.5:11435', '127.0.0.1', '127.0.0.1:0', '127.0.0.1:70000',
                    'localhost:11435', 'example.com:80', ':11435']:
            with self.assertRaises(ValueError, msg=bad):
                wm.loopback_endpoint(bad)


if __name__ == '__main__':
    unittest.main()

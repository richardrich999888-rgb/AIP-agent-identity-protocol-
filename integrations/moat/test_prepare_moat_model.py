#!/usr/bin/env python3
"""Unit tests for prepare_moat_model.py: every integrity check, no network.

The reviewed manifest is committed as a fixture (fixtures/, 858 public
bytes, the registry's content-addressed blob). Blobs are synthesized in a
temporary directory. Run: python3 -I test_prepare_moat_model.py
"""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import prepare_moat_model as pm  # noqa: E402

FIXTURE = HERE / 'fixtures' / 'qwen2.5-7b-instruct-q4_K_M.manifest.json'


def write_blob(models, data):
    """Store `data` as a content-addressed blob; return its layer entry."""
    digest = 'sha256:' + hashlib.sha256(data).hexdigest()
    path = pm.blob_path(models, digest)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {'digest': digest, 'size': len(data)}


class ManifestTests(unittest.TestCase):
    def test_the_reviewed_manifest_validates_and_pins_the_gguf_layer(self):
        value = pm.validate_manifest_bytes(FIXTURE.read_bytes())
        models = [x for x in value['layers'] if x['mediaType'] == pm.GGUF_MEDIA_TYPE]
        self.assertEqual(models[0]['digest'], 'sha256:' + pm.GGUF_SHA256)
        self.assertEqual(models[0]['size'], pm.GGUF_SIZE)

    def test_one_changed_byte_is_refused(self):
        data = bytearray(FIXTURE.read_bytes())
        data[-3] ^= 0x01
        with self.assertRaises(ValueError):
            pm.validate_manifest_bytes(bytes(data))

    def test_a_longer_or_shorter_document_is_refused(self):
        data = FIXTURE.read_bytes()
        for bad in (data + b' ', data[:-1]):
            with self.assertRaises(ValueError):
                pm.validate_manifest_bytes(bad)


class BlobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.models = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_blob_with_its_digest_and_size_verifies(self):
        layer = write_blob(self.models, b'GGUF\x03rest-of-model')
        pm.verify_layer(self.models, layer)
        pm.verify_gguf_magic(pm.blob_path(self.models, layer['digest']))

    def test_a_tampered_blob_is_refused(self):
        layer = write_blob(self.models, b'GGUF original')
        pm.blob_path(self.models, layer['digest']).write_bytes(b'GGUF modified')
        with self.assertRaises(ValueError):
            pm.verify_layer(self.models, layer)

    def test_a_blob_of_the_wrong_size_is_refused_before_hashing(self):
        layer = write_blob(self.models, b'GGUF payload')
        with self.assertRaises(ValueError):
            pm.verify_layer(self.models, dict(layer, size=layer['size'] + 1))

    def test_a_non_gguf_model_layer_is_refused(self):
        layer = write_blob(self.models, b'PK\x03\x04 zip, not gguf')
        with self.assertRaises(ValueError):
            pm.verify_gguf_magic(pm.blob_path(self.models, layer['digest']))

    def test_a_malformed_digest_never_becomes_a_path(self):
        for bad in ('sha256:../../etc/passwd', 'md5:' + '0' * 32, 'sha256:' + 'A' * 64, None):
            with self.assertRaises(ValueError):
                pm.blob_path(self.models, bad)

    def test_a_missing_tag_fails_closed(self):
        with self.assertRaises(OSError):
            pm.stored_manifest(self.models)

    def test_a_tag_pointing_at_another_manifest_is_refused(self):
        other = write_blob(self.models, json.dumps({'schemaVersion': 2}).encode())
        name = self.models / 'manifests-v2/ollama.com' / pm.REPOSITORY / pm.TAG
        name.parent.mkdir(parents=True)
        os.symlink(pm.blob_path(self.models, other['digest']), name)
        write_blob(self.models, FIXTURE.read_bytes())
        with self.assertRaises(ValueError):
            pm.stored_manifest(self.models)


class EnvironmentTests(unittest.TestCase):
    def test_the_bootstrap_environment_carries_no_credentials(self):
        env = pm.bootstrap_environment(Path('/opt/llm/ollama'))
        self.assertEqual(env['OLLAMA_NO_CLOUD'], '1')
        self.assertEqual(env['OLLAMA_HOST'], pm.BOOTSTRAP_HOST)
        allowed = {'PATH', 'HOME', 'OLLAMA_MODELS', 'LD_LIBRARY_PATH', 'OLLAMA_HOST',
                   'OLLAMA_NO_CLOUD', 'HTTPS_PROXY', 'https_proxy', 'SSL_CERT_FILE'}
        self.assertTrue(set(env) <= allowed, set(env) - allowed)


if __name__ == '__main__':
    unittest.main()

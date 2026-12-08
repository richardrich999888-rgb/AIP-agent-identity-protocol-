#!/usr/bin/env python3
"""Add the pinned 7B model (qwen2.5 7B instruct, Q4_K_M GGUF) to an existing
pinned Ollama runtime, and verify every byte against a reviewed manifest.

Runs after validation/enterprise/prepare_local_model.py has provisioned the
runtime under --root. Never reads account credentials; cloud inference stays
disabled. Integrity does not depend on the registry, the proxy or the pull:

  1. The manifest is fetched from the registry's immutable content-addressed
     route and must match MANIFEST_SHA256 and MANIFEST_SIZE.
  2. Ollama pulls the tag into --root/models.
  3. The tag's stored manifest must be that same blob, every layer it lists
     must match its digest and size, and the model layer must match the
     pinned GGUF digest and size and begin with the GGUF magic.

Any mismatch is an error and nothing is pinned.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.request
from pathlib import Path

MODEL = 'qwen2.5:7b-instruct-q4_K_M'
REPOSITORY = 'library/qwen2.5'
TAG = '7b-instruct-q4_K_M'
MANIFEST_SHA256 = '845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e'
MANIFEST_SIZE = 858
MANIFEST_MEDIA_TYPE = 'application/vnd.docker.distribution.manifest.v2+json'
MANIFEST_URL = ('https://registry.ollama.ai/v2/' + REPOSITORY + '/blobs/sha256:'
                + MANIFEST_SHA256)
GGUF_MEDIA_TYPE = 'application/vnd.ollama.image.model'
GGUF_SHA256 = '2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730'
GGUF_SIZE = 4683073952
GGUF_MAGIC = b'GGUF'
# The bootstrap server listens here only while pulling; the run's server
# (127.0.0.1:11435) is a different process.
BOOTSTRAP_HOST = '127.0.0.1:11436'
PULL_TIMEOUT_S = 3600
READY_POLLS = 100
READY_POLL_S = 0.2


def sha256_file(path):
    """SHA-256 hex digest of the file at `path`, streamed."""
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def validate_manifest_bytes(data):
    """Parse `data` as the reviewed manifest; raise ValueError on any
    difference in length, digest, schema, or the pinned model layer."""
    if len(data) != MANIFEST_SIZE or hashlib.sha256(data).hexdigest() != MANIFEST_SHA256:
        raise ValueError('manifest differs from the reviewed digest/length')
    value = json.loads(data)
    if value.get('schemaVersion') != 2 or value.get('mediaType') != MANIFEST_MEDIA_TYPE:
        raise ValueError('unexpected manifest schema')
    models = [x for x in value.get('layers', []) if x.get('mediaType') == GGUF_MEDIA_TYPE]
    if len(models) != 1:
        raise ValueError('manifest must list exactly one model layer')
    if models[0].get('digest') != 'sha256:' + GGUF_SHA256 or models[0].get('size') != GGUF_SIZE:
        raise ValueError('model layer differs from the pinned GGUF digest/size')
    return value


def blob_path(models, digest):
    """Path of the blob for `digest` ("sha256:<64 hex>") under `models`."""
    if not isinstance(digest, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise ValueError('invalid layer digest')
    return Path(models) / 'blobs' / digest.replace(':', '-')


def verify_layer(models, layer):
    """Raise ValueError unless the stored blob has the layer's size and digest."""
    path = blob_path(models, layer['digest'])
    if path.stat().st_size != layer['size'] or sha256_file(path) != layer['digest'].split(':')[1]:
        raise ValueError('layer content/size mismatch: ' + layer['digest'])


def verify_gguf_magic(path):
    """Raise ValueError unless the file at `path` starts with the GGUF magic."""
    with open(path, 'rb') as stream:
        if stream.read(len(GGUF_MAGIC)) != GGUF_MAGIC:
            raise ValueError('model layer is not a GGUF file')


def stored_manifest(models):
    """The manifest Ollama stored for the tag: it must be the reviewed blob."""
    name = Path(models) / 'manifests-v2/ollama.com' / REPOSITORY / TAG
    expected = blob_path(models, 'sha256:' + MANIFEST_SHA256)
    if name.resolve(strict=True) != expected.resolve(strict=True):
        raise ValueError('stored tag does not reference the reviewed manifest blob')
    return validate_manifest_bytes(expected.read_bytes()[:MANIFEST_SIZE + 1])


def verify_model(models):
    """Verify the stored tag end to end; return the manifest."""
    value = stored_manifest(models)
    for layer in [value['config'], *value['layers']]:
        verify_layer(models, layer)
    verify_gguf_magic(blob_path(models, 'sha256:' + GGUF_SHA256))
    return value


def fetch_reviewed_manifest():
    """Fetch the manifest from the immutable blob route and validate it."""
    request = urllib.request.Request(MANIFEST_URL, headers={'Accept': 'application/octet-stream'})
    with urllib.request.urlopen(request, timeout=30) as response:
        return validate_manifest_bytes(response.read(MANIFEST_SIZE + 1))


def bootstrap_environment(root):
    """Environment for the pulling server: no credentials, cloud disabled.
    An egress proxy, if set, is passed through; integrity does not rely on it."""
    env = {'PATH': os.defpath, 'HOME': str(root / 'bootstrap-home'),
           'OLLAMA_MODELS': str(root / 'models'), 'LD_LIBRARY_PATH': str(root / 'lib/ollama'),
           'OLLAMA_HOST': BOOTSTRAP_HOST, 'OLLAMA_NO_CLOUD': '1'}
    for name in ('HTTPS_PROXY', 'https_proxy', 'SSL_CERT_FILE'):
        if os.environ.get(name):
            env[name] = os.environ[name]
    return env


def pull(root):
    """Pull MODEL with a temporary server; always stop the server."""
    env = bootstrap_environment(root)
    with (root / 'bootstrap-moat-model.log').open('wb') as log:
        server = subprocess.Popen([str(root / 'bin/ollama'), 'serve'], env=env,
                                  stdout=log, stderr=log)
        try:
            for _ in range(READY_POLLS):
                if server.poll() is not None:
                    raise ValueError('bootstrap server exited; see bootstrap-moat-model.log')
                try:
                    with urllib.request.urlopen('http://' + BOOTSTRAP_HOST + '/api/version',
                                                timeout=1):
                        break
                except OSError:
                    time.sleep(READY_POLL_S)
            else:
                raise TimeoutError('bootstrap server readiness timeout')
            subprocess.run([str(root / 'bin/ollama'), 'pull', MODEL], env=env,
                           stdout=log, stderr=log, check=True, timeout=PULL_TIMEOUT_S)
        finally:
            server.terminate()
            try:
                server.wait(timeout=20)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('--root', type=Path, required=True,
                   help='runtime root provisioned by prepare_local_model.py')
    args = p.parse_args()
    root = args.root.resolve()
    if not (root / 'bin/ollama').is_file():
        raise SystemExit('no pinned runtime under --root; run prepare_local_model.py first')
    fetch_reviewed_manifest()
    pull(root)
    manifest = verify_model(root / 'models')
    pin = {'model': MODEL, 'manifest_sha256': MANIFEST_SHA256, 'manifest_bytes': MANIFEST_SIZE,
           'manifest_source_url': MANIFEST_URL, 'gguf_sha256': GGUF_SHA256,
           'gguf_bytes': GGUF_SIZE, 'manifest': manifest, 'every_blob_hash_verified': True,
           'cloud_inference': 'disabled', 'api_credentials_used': False}
    (root / 'moat-model-pin.json').write_text(json.dumps(pin, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'model_pin': str(root / 'moat-model-pin.json')}))


if __name__ == '__main__':
    main()

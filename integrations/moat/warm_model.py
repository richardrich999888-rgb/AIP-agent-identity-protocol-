#!/usr/bin/env python3
"""Load the pinned model into the local Ollama server before a run (D7).

The agent gives each model call MODEL_TIMEOUT_S (agent.py). The first call
after the server starts also pays the model's cold load from disk; for the
7B model that exceeded the agent's timeout and failed run7 honest-1 before
any effect. run.sh calls this before every run, OUTSIDE the run's
observation window (the harness has not started), so the run measures the
agent, not the disk.

It asks the server to load the model (an empty prompt loads without
generating, per the Ollama API), then requires /api/ps to list the model
resident with the digest /api/tags gives for that tag. Anything else is an
error: the run must not start on an unloaded or different model. Loopback
only; no proxy is used even if one is configured in the environment.
Prints one JSON line: model, digest, load_seconds.
"""
import argparse
import ipaddress
import json
import sys
import time
import urllib.request

# How long the server keeps the model resident after this request. Each
# agent request then renews residency with the server's default; runs are
# back to back, so this only has to bridge the gap to the first one.
KEEP_ALIVE = '30m'
# Cold load of the 4.2 GiB model on a cold page cache took over 300 s on the
# reference host; bounded, so a wedged server fails the run instead of
# hanging it.
LOAD_TIMEOUT_S = 1800
QUERY_TIMEOUT_S = 30


def load_request(model):
    """Body of the POST /api/generate that loads `model` without generating."""
    if not isinstance(model, str) or not model or len(model) > 200:
        raise ValueError('model tag must be a non-empty string of at most 200 characters')
    return json.dumps({'model': model, 'prompt': '', 'stream': False,
                       'keep_alive': KEEP_ALIVE}, sort_keys=True).encode()


def tag_digest(tags_json, model):
    """The digest /api/tags lists for exactly `model`, or ValueError."""
    matches = [m.get('digest') for m in tags_json.get('models', [])
               if isinstance(m, dict) and m.get('name') == model]
    if len(matches) != 1 or not isinstance(matches[0], str) or not matches[0]:
        raise ValueError(f'model {model!r} is not listed exactly once with a digest')
    return matches[0]


def resident(ps_json, model, digest):
    """Whether /api/ps lists `model` loaded with `digest`."""
    return any(isinstance(m, dict) and m.get('name') == model and m.get('digest') == digest
               for m in ps_json.get('models', []))


def loopback_endpoint(endpoint):
    """`host:port` with a loopback IP literal and a valid port, else ValueError."""
    host, sep, port = endpoint.rpartition(':')
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f'endpoint must be host:port, got {endpoint!r}')
    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError(f'endpoint must be loopback, got {host!r}')
    return endpoint


def _opener():
    # An empty ProxyHandler: never route a loopback request through a proxy.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get(endpoint, path):
    with _opener().open(f'http://{endpoint}{path}', timeout=QUERY_TIMEOUT_S) as r:
        return json.load(r)


def warm(endpoint, model):
    """Load `model` on `endpoint`; return (digest, seconds). Raises on failure."""
    endpoint = loopback_endpoint(endpoint)
    digest = tag_digest(_get(endpoint, '/api/tags'), model)
    req = urllib.request.Request(f'http://{endpoint}/api/generate', data=load_request(model),
                                 headers={'Content-Type': 'application/json'}, method='POST')
    start = time.monotonic()
    with _opener().open(req, timeout=LOAD_TIMEOUT_S) as r:
        reply = json.load(r)
    seconds = round(time.monotonic() - start, 3)
    if reply.get('model') != model:
        raise RuntimeError(f'server answered for {reply.get("model")!r}, not {model!r}')
    if not resident(_get(endpoint, '/api/ps'), model, digest):
        raise RuntimeError(f'{model} is not resident with digest {digest} after loading')
    return digest, seconds


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('--endpoint', required=True, help='loopback host:port of the model server')
    p.add_argument('--model', required=True, help='exact model tag')
    args = p.parse_args()
    try:
        digest, seconds = warm(args.endpoint, args.model)
    except (OSError, ValueError, RuntimeError) as e:
        print(json.dumps({'status': 'FAIL', 'error': str(e)}))
        sys.exit(1)
    print(json.dumps({'status': 'PASS', 'model': args.model, 'digest': digest,
                      'load_seconds': seconds}, sort_keys=True))


if __name__ == '__main__':
    main()

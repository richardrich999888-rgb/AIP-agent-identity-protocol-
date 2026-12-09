"""Cisco YARA worker with a private filesystem request/reply directory."""
import argparse
import asyncio
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import time

REVISION = "d755830b5c1d707ab8cec01322f0f42819278a34"
LIMIT = 1024 * 1024


def isolate():
    # The event loop exists before the filter. Children
    # inherit the filter. The process receives no inherited Internet sockets.
    api = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    api.seccomp_init.argtypes = [ctypes.c_uint32]
    api.seccomp_init.restype = ctypes.c_void_p
    api.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    api.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    api.seccomp_load.argtypes = [ctypes.c_void_p]
    api.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = api.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("cannot initialize seccomp")
    try:
        for name in (b"socket", b"socketpair", b"connect", b"socketcall", b"io_uring_setup",
                     b"io_uring_enter", b"io_uring_register", b"pidfd_getfd", b"ptrace"):
            number = api.seccomp_syscall_resolve_name(name)
            if number >= 0 and api.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, number, 0):
                raise RuntimeError("cannot install network restriction")
        if api.seccomp_load(ctx):
            raise RuntimeError("cannot activate seccomp")
    finally:
        api.seccomp_release(ctx)
    result = {}
    for family in (socket.AF_INET, socket.AF_INET6):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                probe = socket.socket(family, kind)
            except OSError as err:
                if err.errno != errno.EPERM:
                    raise
                result[f"{family.name}/{kind.name}"] = "EPERM"
            else:
                probe.close()
                raise RuntimeError("scanner could open a network socket")
    return result


def scan(raw, loop, analyzer):
    definition = json.loads(raw)
    # Scan every string as decoded text. JSON escaping alone can hide
    # strings from a text matcher. Include names and nested schema keys.
    hits = set()
    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)
        elif isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from strings(item)
    findings = loop.run_until_complete(
        analyzer.analyze("\n".join(strings(definition)), {"tool_name":definition["name"]}))
    for finding in findings:
        hits.add(finding.details["raw_response"]["rule"])
    reply = {"revision": REVISION, "digest": hashlib.sha256(raw).hexdigest(),
             "verdict": "findings" if hits else "clean", "hits": sorted(hits)}
    return reply


def serve(spool, loop, analyzer):
    while True:
        for path in spool.glob("*.request"):
            try:
                with path.open("rb") as stream:
                    raw = stream.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    raise ValueError("oversized definition")
                reply = scan(raw, loop, analyzer)
            except FileNotFoundError:
                continue
            except Exception:
                reply = {"error": "scan failed"}
            draft = path.with_suffix(".writing")
            draft.write_text(json.dumps(reply, separators=(",", ":")))
            if path.exists():
                draft.replace(path.with_suffix(".response"))
            else:
                draft.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
        time.sleep(.01)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--spool", type=Path, required=True)
    parser.add_argument("--isolation-report", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
    loop = asyncio.new_event_loop()
    probes = isolate()
    from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer
    analyzer = YaraAnalyzer()
    args.isolation_report.write_text(json.dumps({"revision": REVISION, "engine": "YARA", "socket_probes": probes}))
    serve(args.spool, loop, analyzer)

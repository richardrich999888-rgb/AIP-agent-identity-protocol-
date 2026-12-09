#!/usr/bin/env python3
"""Decisions for the two-host acceptance run (S2), kept out of shell.

`two_host_acceptance.sh` gathers facts on each host and asks this file
whether they support the claim "the collector ran on a different host from
the observed agent". Every check fails closed and names its reason.

What "different host" means here, and why:
  - Different kernel boot: `/proc/sys/kernel/random/boot_id` is per kernel
    boot and is shared by every container on one kernel, so two containers
    (or two processes) on one machine cannot pass.
  - Different machine id: `/etc/machine-id`. Equal ids mean the same
    installation or an unregenerated clone; either way the run refuses
    rather than guess.
  - The collector endpoint the probe dials is not loopback and is not an
    address of the agent host.
  - The signed archive's bound processes carry the AGENT host's boot id and
    never the collector host's: the observations were made on A, the
    signatures on B.
None of this establishes that the two hosts are independently administered;
that is an organizational fact the runbook asks the operator to record.

Subcommands (all print one JSON line; exit 0 only on PASS):
  facts                              this host's facts
  distinct A.json B.json             the two hosts differ
  endpoint HOST:PORT A.json          the collector endpoint is remote to A
  archive ARCHIVE.jsonl A.json B.json  the archive's processes ran on A only
"""
import ipaddress
import json
import socket
import subprocess
import sys
import uuid
from pathlib import Path

BOOT_ID = Path('/proc/sys/kernel/random/boot_id')
MACHINE_ID = Path('/etc/machine-id')
# Bound on archive size read here: a two-host acceptance run is minutes long.
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024


def host_facts():
    """This host's identity facts and its own addresses."""
    addrs = set()
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, fam):
                addrs.add(info[4][0])
        except OSError:
            pass
    try:
        out = subprocess.run(['hostname', '-I'], capture_output=True, text=True,
                             timeout=5, check=False).stdout
        addrs.update(out.split())
    except (OSError, ValueError):
        pass
    return {'boot_id': BOOT_ID.read_text().strip(),
            'machine_id': MACHINE_ID.read_text().strip() if MACHINE_ID.exists() else '',
            'hostname': socket.gethostname(),
            'addrs': sorted(a.split('%')[0] for a in addrs)}


def distinct(a, b):
    """Reasons the two hosts are NOT shown to be distinct (empty = distinct)."""
    reasons = []
    for key in ('boot_id', 'machine_id'):
        if not a.get(key) or not b.get(key):
            reasons.append(f'{key} missing on a host; cannot establish distinctness')
        elif a[key] == b[key]:
            reasons.append(f'same {key} on both hosts ({a[key]}): one kernel/installation')
    return reasons


def endpoint_remote(endpoint, a):
    """Reasons `endpoint` (host:port) is not a remote address for host A."""
    host, sep, port = endpoint.rpartition(':')
    host = host.strip('[]')
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        return [f'endpoint must be host:port, got {endpoint!r}']
    try:
        resolved = {info[4][0] for info in socket.getaddrinfo(host, int(port))}
    except OSError as e:
        return [f'endpoint host {host!r} does not resolve: {e}']
    reasons = []
    own = set(a.get('addrs', []))
    for ip in sorted(resolved):
        if ipaddress.ip_address(ip.split('%')[0]).is_loopback:
            reasons.append(f'endpoint resolves to loopback {ip}')
        elif ip in own:
            reasons.append(f'endpoint resolves to {ip}, an address of the agent host')
    return reasons


def _uuid_of(raw):
    if isinstance(raw, list) and len(raw) == 16 and all(isinstance(x, int) and 0 <= x < 256
                                                        for x in raw):
        return str(uuid.UUID(bytes=bytes(raw)))
    raise ValueError(f'boot_id is not 16 bytes: {raw!r}')


def archive_boot_ids(lines):
    """Every boot id named by a bound process in an attested-batch archive."""
    seen = set()
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        rec = json.loads(line)
        batch = rec['batch']
        for ev in batch.get('kernel_events', []):
            if ev.get('bound'):
                seen.add(_uuid_of(ev['bound']['process']['boot_id']))
        for ob in batch.get('observations', []):
            seen.add(_uuid_of(ob['observed']['process']['boot_id']))
    return seen


def archive_from_a(lines, a, b):
    """Reasons the archive does not show processes observed on A only."""
    seen = archive_boot_ids(lines)
    reasons = []
    if a['boot_id'] not in seen:
        reasons.append('no bound process in the archive carries the agent host boot_id')
    if b['boot_id'] in seen:
        reasons.append('the archive binds a process on the collector host')
    other = seen - {a['boot_id'], b['boot_id']}
    if other:
        reasons.append(f'the archive binds processes from unknown boots: {sorted(other)}')
    return reasons


def _load(path):
    return json.loads(Path(path).read_text())


def main(argv):
    if not argv:
        raise SystemExit(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd == 'facts' and not args:
        print(json.dumps(host_facts(), sort_keys=True))
        return 0
    if cmd == 'distinct' and len(args) == 2:
        reasons = distinct(_load(args[0]), _load(args[1]))
    elif cmd == 'endpoint' and len(args) == 2:
        reasons = endpoint_remote(args[0], _load(args[1]))
    elif cmd == 'archive' and len(args) == 3:
        path = Path(args[0])
        if path.stat().st_size > MAX_ARCHIVE_BYTES:
            reasons = [f'archive larger than {MAX_ARCHIVE_BYTES} bytes']
        else:
            reasons = archive_from_a(path.read_text().splitlines(), _load(args[1]),
                                     _load(args[2]))
    else:
        raise SystemExit(__doc__)
    print(json.dumps({'check': cmd, 'status': 'FAIL' if reasons else 'PASS',
                      'reasons': reasons}, sort_keys=True))
    return 1 if reasons else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

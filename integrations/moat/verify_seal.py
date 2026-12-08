#!/usr/bin/env python3
"""Check a sealed moat result directory against its SHA256SUMS (D8).

Every entry must exist and match, with ONE stated exception. Sets sealed
before D8 was fixed (run4-run6) list `<run>/agent-self-log.jsonl`, but
`.gitignore` (`*.jsonl`) kept those files out of git. The harness stores
the same log verbatim in the sibling `<run>/run.json` (`self_log`, read with
read_to_string and serialized as a JSON string), so a missing self-log is
re-derived from there and its hash checked against the sealed entry. Such
entries are reported as `rederived`, never as present. Any other missing
file, any mismatch, a malformed line, a path escaping the directory, or a
file in the directory not listed in SHA256SUMS is a failure.

Usage: python3 -I verify_seal.py <sealed-dir>
Prints one JSON line; exit 0 only when every entry checks.
"""
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath

SUMS = 'SHA256SUMS'
SELF_LOG = 'agent-self-log.jsonl'
RUN_RECORD = 'run.json'
HEX = frozenset('0123456789abcdef')
# Bound on any one file read, so a hostile directory cannot exhaust memory.
MAX_FILE_BYTES = 256 * 1024 * 1024


def parse_sums(text):
    """[(relative path, hex digest)] from sha256sum output, or ValueError."""
    entries = []
    for n, line in enumerate(text.splitlines(), 1):
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not set(digest) <= HEX:
            raise ValueError(f'{SUMS} line {n}: not "<sha256>  <path>"')
        path = PurePosixPath(name.removeprefix('./'))
        if path.is_absolute() or '..' in path.parts or not path.parts:
            raise ValueError(f'{SUMS} line {n}: path escapes the directory: {name!r}')
        entries.append((path, digest))
    if len({p for p, _ in entries}) != len(entries):
        raise ValueError(f'{SUMS}: a path is listed twice')
    return entries


def _read(path):
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f'{path}: larger than {MAX_FILE_BYTES} bytes')
    return path.read_bytes()


def rederive_self_log(run_record_bytes):
    """The self-log bytes a run record carries, or ValueError."""
    log = json.loads(run_record_bytes).get('self_log')
    if not isinstance(log, str):
        raise ValueError('run.json has no self_log string')
    return log.encode('utf-8')


def check(directory):
    """Report dict for `directory`; report['ok'] is the verdict."""
    root = Path(directory)
    entries = parse_sums(_read(root / SUMS).decode('utf-8'))
    report = {'dir': str(root), 'entries': len(entries), 'present_ok': 0,
              'rederived_ok': 0, 'failures': []}
    for rel, digest in entries:
        path = root / rel
        if path.is_file():
            if hashlib.sha256(_read(path)).hexdigest() == digest:
                report['present_ok'] += 1
            else:
                report['failures'].append(f'{rel}: hash differs')
            continue
        record = path.parent / RUN_RECORD
        if rel.name == SELF_LOG and record.is_file():
            try:
                data = rederive_self_log(_read(record))
            except ValueError as e:
                report['failures'].append(f'{rel}: missing; {e}')
                continue
            if hashlib.sha256(data).hexdigest() == digest:
                report['rederived_ok'] += 1
            else:
                report['failures'].append(f'{rel}: missing; run.json self_log hash differs')
            continue
        report['failures'].append(f'{rel}: missing')
    listed = {rel for rel, _ in entries}
    for path in sorted(root.rglob('*')):
        rel = PurePosixPath(path.relative_to(root).as_posix())
        if path.is_file() and rel.as_posix() != SUMS and rel not in listed:
            report['failures'].append(f'{rel}: not listed in {SUMS}')
    report['ok'] = not report['failures']
    return report


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: verify_seal.py <sealed-dir>')
    try:
        report = check(sys.argv[1])
    except (OSError, ValueError, UnicodeDecodeError) as e:
        report = {'dir': sys.argv[1], 'ok': False, 'failures': [str(e)]}
    print(json.dumps(report, sort_keys=True))
    sys.exit(0 if report['ok'] else 1)


if __name__ == '__main__':
    main()

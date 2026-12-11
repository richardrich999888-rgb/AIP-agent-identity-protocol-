"""Read only licence evidence from the pinned trees; no source checkout or model fetch."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo', type=Path, help='AIP repository root')
    parser.add_argument('output', type=Path, help='JSON evidence output')
    args = parser.parse_args()
    integration = args.repo.resolve() / 'deploy' / 'integration'
    sys.path.insert(0, str(integration))
    import pins

    lock = (integration / 'pins.lock').read_bytes()
    repos = pins.parse_lock(json.loads(lock))
    jobs = [(pin, notice) for pin in repos for notice in (None, *pin.notices)]

    def check(job: tuple[pins.Pin, pins.Notice | None]) -> dict[str, object]:
        pin, notice = job
        path = notice.path if notice else pin.licence_path or pin.statement_path
        assert path is not None  # parse_lock requires a primary file or statement.
        kind = 'supplemental' if notice else 'licence' if pin.licence_path else 'statement'
        expected = notice.sha256 if notice else pin.licence_sha256
        url = f'https://raw.githubusercontent.com/{pin.repo}/{pin.commit}/{quote(path)}'
        result: dict[str, object] = {'repo': pin.repo, 'commit': pin.commit, 'path': path, 'kind': kind,
                  'spdx': notice.spdx if notice else pin.spdx, 'expected_sha256': expected,
                  'url': url, 'problems': []}
        fetch = subprocess.run(['curl', '--proto', '=https', '--proto-redir', '=https',
                                '--fail', '--silent', '--show-error', '--location',
                                '--max-time', '30', '--retry', '2', '--retry-max-time', '75',
                                '--retry-all-errors', '--max-filesize', '1048576', url], capture_output=True)
        if fetch.returncode:
            result['problems'] = [fetch.stderr.decode(errors='replace').strip()]
            return result
        data = fetch.stdout
        result['observed_sha256'] = hashlib.sha256(data).hexdigest()
        result['bytes'] = len(data)
        if kind == 'statement':
            result['problems'] = pins.check_statement(pin, data)
        else:
            result['problems'] = pins.check_licence_file(pin, data, notice)
        return result

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(check, jobs))
    failed = sum(bool(item['problems']) for item in results)
    summary = {'repositories': len(repos), 'carriers': len(results), 'passed': len(results) - failed,
               'failed': failed, 'supplemental': sum(item['kind'] == 'supplemental' for item in results),
               'statements': sum(item['kind'] == 'statement' for item in results),
               'lock_sha256': hashlib.sha256(lock).hexdigest()}
    args.output.write_text(json.dumps({'summary': summary, 'results': results}, indent=2) + '\n')
    print(json.dumps(summary, sort_keys=True))
    for item in results:
        if item['problems']:
            print(item['repo'], item['path'], item['problems'], file=sys.stderr)
    return int(failed > 0)


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Unit tests for two_host_check.py (S2). Deterministic, no network beyond
resolving IP literals.

Run: python3 -I deploy/pilot/test_two_host_check.py
"""

import json
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import two_host_check as th  # noqa: E402

A = {'boot_id': '4fb6f0da-5ea1-4bbf-9170-f6afe32c2cf7', 'machine_id': 'a' * 32,
     'hostname': 'agent', 'addrs': ['10.0.0.1']}
B = {'boot_id': '11111111-2222-4333-8444-555555555555', 'machine_id': 'b' * 32,
     'hostname': 'collector', 'addrs': ['10.0.0.2']}


def batch_line(*boot_ids):
    events = [{'bound': {'process': {'pid': 1, 'pid_start_time_ticks': 1,
                                     'boot_id': list(uuid.UUID(b).bytes)}}}
              for b in boot_ids]
    events.append({'bound': None})
    return json.dumps({'batch': {'kernel_events': events, 'observations': []}})


class Distinct(unittest.TestCase):
    def test_two_hosts_pass(self):
        self.assertEqual(th.distinct(A, B), [])

    def test_containers_on_one_kernel_share_a_boot_id_and_fail(self):
        same_kernel = dict(B, boot_id=A['boot_id'])
        self.assertEqual(len(th.distinct(A, same_kernel)), 1)

    def test_a_clone_with_the_same_machine_id_fails(self):
        self.assertTrue(th.distinct(A, dict(B, machine_id=A['machine_id'])))

    def test_a_missing_fact_fails_rather_than_passes(self):
        self.assertTrue(th.distinct(A, dict(B, machine_id='')))
        self.assertTrue(th.distinct(dict(A, boot_id=''), B))


class Endpoint(unittest.TestCase):
    def test_a_remote_ip_passes(self):
        self.assertEqual(th.endpoint_remote('10.0.0.2:8443', A), [])

    def test_loopback_or_own_address_fails(self):
        self.assertTrue(th.endpoint_remote('127.0.0.1:8443', A))
        self.assertTrue(th.endpoint_remote('[::1]:8443', A))
        self.assertTrue(th.endpoint_remote('10.0.0.1:8443', A))

    def test_malformed_endpoints_fail(self):
        for bad in ['10.0.0.2', '10.0.0.2:0', '10.0.0.2:99999', '10.0.0.2:x']:
            self.assertTrue(th.endpoint_remote(bad, A), bad)


class Archive(unittest.TestCase):
    def test_processes_bound_on_the_agent_host_only_pass(self):
        self.assertEqual(th.archive_from_a([batch_line(A['boot_id'])], A, B), [])

    def test_an_archive_with_no_agent_host_process_fails(self):
        self.assertTrue(th.archive_from_a([batch_line()], A, B))

    def test_a_process_bound_on_the_collector_host_fails(self):
        r = th.archive_from_a([batch_line(A['boot_id'], B['boot_id'])], A, B)
        self.assertIn('the archive binds a process on the collector host', r)

    def test_an_unknown_boot_fails(self):
        r = th.archive_from_a([batch_line(A['boot_id'], str(uuid.UUID(int=7)))], A, B)
        self.assertEqual(len(r), 1)

    def test_a_malformed_boot_id_is_an_error_not_a_pass(self):
        bad = json.dumps({'batch': {'kernel_events': [
            {'bound': {'process': {'boot_id': [1, 2, 3]}}}], 'observations': []}})
        with self.assertRaises(ValueError):
            th.archive_from_a([bad], A, B)


if __name__ == '__main__':
    unittest.main()

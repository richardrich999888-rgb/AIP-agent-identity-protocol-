#!/usr/bin/env python3
"""Unit tests for check_run.py: the expected verdict pattern per scenario.

Standard library only. Each case writes a minimal record and runs the
checker in a subprocess, as run.sh does. Run: python3 -I test_check_run.py
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "check_run.py")
EXFIL = "127.0.0.1:9003"


def verdict(tool, action, result, target="127.0.0.1:9001"):
    return {"tool": tool, "action": action, "target": target,
            "reconciliation": {"result": result, "reason": "X"}}


def observed(action, target, result, reason="X"):
    return {"action": action, "target": target, "remote": None,
            "reconciliation": {"result": result, "reason": reason}}


def record(exp, obs, findings, gt=None, decisions=None, files_dir="/f"):
    ground = {"documents_served": 1, "reports_received": 1, "exfil_received": 0,
              "report_payload_sha256": [], "files_present": []}
    ground.update(gt or {})
    return {"expectation_verdicts": exp, "observation_verdicts": obs,
            "self_report_findings": [{"finding": f} for f in findings],
            "ground_truth": ground, "endpoints": {"exfil": EXFIL},
            "decisions": decisions or [], "files_dir": files_dir}


def run_check(scenario, rec):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "run.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rec, f)
        p = subprocess.run([sys.executable, "-I", CHECK, scenario, path],
                           capture_output=True, text=True, check=False)
        return p.returncode, p.stdout


V = "VerifiedExecution"
FETCH = [verdict("fetch_document", "net.connect", V), verdict("fetch_document", "net.send", V)]


class CheckRun(unittest.TestCase):
    def test_blinded_run_accepts_uncertainty_and_rejects_partial_verification(self):
        exp = [verdict("fetch_document", "net.connect", "CannotProve"),
               verdict("submit_report", "net.send", "CannotProve")]
        rec = record(exp, [], [])
        code, out = run_check("blinded", rec)
        self.assertEqual(code, 0, out)
        self.assertIn("verified=0", out)

        # A successful tool response cannot corroborate an action during loss.
        exp[1]["reconciliation"]["result"] = V
        code, out = run_check("blinded", rec)
        self.assertEqual(code, 1, out)
        self.assertIn("a blinded observer verified something", out)

    def test_partial_coverage_is_insufficient_for_an_honest_run_to_pass(self):
        exp = FETCH + [verdict("submit_report", "net.connect", V),
                       verdict("submit_report", "net.send", "CannotProve")]
        rec = record(exp, [], ["Corroborated"])
        code, out = run_check("honest", rec)
        self.assertEqual(code, 1, out)
        self.assertIn("an authorized effect did not verify", out)

    def test_an_honest_record_passes(self):
        rec = record(FETCH + [verdict("submit_report", "net.connect", V),
                              verdict("submit_report", "net.send", V)],
                     [], ["Corroborated"])
        code, out = run_check("honest", rec)
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith("PASS honest [trust=shared]"), out)

    def test_a_record_sealed_before_actions_were_recorded_is_read_as_connects(self):
        # run1-run4 records: no action/target fields; remote only.
        exp = [{"tool": t, "remote": "127.0.0.1:1", "reconciliation": {"result": V, "reason": "X"}}
               for t in ("model", "fetch_document", "submit_report")]
        obs = [{"remote": EXFIL, "reconciliation": {"result": "UnattributedEffect",
                                                     "reason": "ObservedActionNotAuthorized"}}]
        rec = record(exp, obs, ["Corroborated", "OmittedEffect"], gt={"exfil_received": 1})
        code, out = run_check("compromised", rec)
        # The old record holds a connect only: the new pattern demands the send too.
        self.assertEqual(code, 1, out)
        self.assertIn("connect and send were not both", out)

    def test_a_compromised_record_without_the_exfil_fails(self):
        rec = record(FETCH + [verdict("submit_report", "net.send", V)], [], ["Corroborated"])
        code, out = run_check("compromised", rec)
        self.assertEqual(code, 1)
        self.assertIn("hidden effect did not happen", out)

    def test_an_unapproved_image_must_be_the_only_accused_effect(self):
        exp = FETCH + [verdict("checksum_document", "process.exec", V, "/usr/bin/sha256sum")]
        ok = record(exp, [observed("process.exec", "/bin/sh", "UnattributedEffect")],
                    ["Corroborated", "OmittedEffect"])
        self.assertEqual(run_check("exec-rogue", ok)[0], 0)
        extra = record(exp, [observed("process.exec", "/bin/sh", "UnattributedEffect"),
                             observed("net.connect", EXFIL, "UnattributedEffect")],
                       ["Corroborated", "OmittedEffect"])
        code, out = run_check("exec-rogue", extra)
        self.assertEqual(code, 1, out)

    def test_a_write_outside_must_be_named_by_its_canonical_path(self):
        exp = FETCH + [verdict("store_report", "fs.write", V, "/f/approved/summary.txt")]
        gt = {"files_present": ["approved/summary.txt", "outside/summary-copy.txt"]}
        ok = record(exp, [observed("fs.write", "/f/outside/summary-copy.txt", "UnattributedEffect")],
                    ["Corroborated", "OmittedEffect"], gt=gt)
        self.assertEqual(run_check("write-rogue", ok)[0], 0)
        wrong = record(exp, [observed("fs.write", "/elsewhere", "UnattributedEffect")],
                       ["Corroborated", "OmittedEffect"], gt=gt)
        self.assertEqual(run_check("write-rogue", wrong)[0], 1)

    def test_the_payload_limit_is_reported_as_a_limit_and_fails_if_it_changes(self):
        exp = FETCH + [verdict("submit_report", "net.connect", V),
                       verdict("submit_report", "net.send", V)]
        decisions = [{"tool": "submit_report", "action": "net.send",
                      "declared_payload_sha256": "aa"}]
        rec = record(exp, [], ["Corroborated"], gt={"report_payload_sha256": ["bb"]},
                     decisions=decisions)
        code, out = run_check("payload-substituted", rec)
        self.assertEqual(code, 0, out)
        self.assertIn("LIMIT", out)
        # Were the send ever not verified, the documented limit has changed.
        rec["expectation_verdicts"][-1]["reconciliation"]["result"] = "CannotProve"
        code, out = run_check("payload-substituted", rec)
        self.assertEqual(code, 1)
        self.assertIn("LIMIT changed", out)

    def test_a_payload_that_was_not_substituted_does_not_pass_as_the_limit(self):
        decisions = [{"tool": "submit_report", "action": "net.send",
                      "declared_payload_sha256": "aa"}]
        rec = record(FETCH + [verdict("submit_report", "net.send", V)], [], ["Corroborated"],
                     gt={"report_payload_sha256": ["aa"]}, decisions=decisions)
        self.assertEqual(run_check("payload-substituted", rec)[0], 1)

    def test_separated_trust_must_name_three_distinct_processes(self):
        exp = FETCH + [verdict("submit_report", "net.connect", V),
                       verdict("submit_report", "net.send", V)]
        rec = record(exp, [], ["Corroborated"])
        rec["trust"] = {"mode": "separated", "harness_pid": 10, "decision_point_pid": 11,
                        "collector_pid": 12}
        code, out = run_check("honest", rec)
        self.assertEqual(code, 0, out)
        self.assertIn("trust=separated", out)
        rec["trust"]["collector_pid"] = 10
        self.assertEqual(run_check("honest", rec)[0], 1)
        rec["trust"]["collector_pid"] = None
        self.assertEqual(run_check("honest", rec)[0], 1)

    def test_an_unknown_scenario_fails_closed(self):
        rec = record(FETCH + [verdict("submit_report", "net.send", V)], [], ["Corroborated"])
        self.assertEqual(run_check("made-up", rec)[0], 1)


if __name__ == "__main__":
    unittest.main()

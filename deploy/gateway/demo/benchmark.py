"""Open-loop loopback MCP benchmark. Each lane owns one initialized JWT session."""
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import time

RATE = 100
SAMPLES = 300
LANES = 8


def percentiles(samples_ns):
    ordered = sorted(samples_ns)
    return {f"p{q}_ms": ordered[math.ceil(len(ordered) * q / 100) - 1] / 1e6 for q in (50, 99)}


def measure(factory, port, arguments):
    sessions = [factory(port) for _ in range(LANES)]
    for session in sessions:
        name = session.discover()[0]["name"]
        response = session.call("tools/call", {"name": name, "arguments": arguments})
        assert response["result"]["content"][0]["text"] == arguments["message"]

    def run_lane(lane):
        rows = []
        for index in range(lane, SAMPLES, LANES):
            scheduled = origin + index * (1_000_000_000 // RATE)
            left = (scheduled - time.monotonic_ns()) / 1e9
            if left > 0:
                time.sleep(left)
            sent = time.monotonic_ns()
            reply = sessions[lane].call("tools/call", {"name": name, "arguments": arguments})
            done = time.monotonic_ns()
            assert reply["result"]["content"][0]["text"] == arguments["message"], reply
            rows.append((index, sent - origin, done - origin, done - sent, done - scheduled))
        return rows

    with ThreadPoolExecutor(LANES) as executor:
        origin = time.monotonic_ns() + 100_000_000
        rows = sorted(row for lane in executor.map(run_lane, range(LANES)) for row in lane)
    return {"dispatch_to_reply": percentiles([r[3] for r in rows]),
            "scheduled_to_reply": percentiles([r[4] for r in rows]),
            "completed_per_second": SAMPLES * 1e9 / max(r[2] for r in rows),
            "samples_ns": rows}


def compare(path, factory, hook, plain, arguments, upstream, database, dp_log, gateway):
    baseline = measure(factory, plain, arguments)
    guarded = measure(factory, hook, arguments)
    guarded_repeat = measure(factory, hook, arguments)
    baseline_repeat = measure(factory, plain, arguments)
    def aggregate(first, second):
        runs = [first, second]
        rows = [row for run in runs for row in run["samples_ns"]]
        return {"dispatch_to_reply": percentiles([r[3] for r in rows]),
                "scheduled_to_reply": percentiles([r[4] for r in rows]),
                "completed_per_second": 2 * SAMPLES * 1e9 / sum(max(r[2] for r in run["samples_ns"]) for run in runs),
                "runs": runs}

    baseline = aggregate(baseline, baseline_repeat)
    guarded = aggregate(guarded, guarded_repeat)
    decision = [int(line.split()[1]) for line in dp_log.read_text().splitlines() if line.startswith("request_ns ")]
    size = LANES + SAMPLES
    assert len(decision) == 2 * size, len(decision)
    decision = decision[LANES:size] + decision[size + LANES:]
    with sqlite3.connect(database) as con:
        receipts = con.execute("SELECT count(*),count(response) FROM calls").fetchone()
    calls = upstream.calls
    expected = 2 * (SAMPLES + LANES)
    assert len(calls) == expected * 2 and sum(bool(c["decision"]) for c in calls) == expected
    assert receipts == (expected, expected)
    cpu = next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
               if s.startswith("model name") or s.startswith("Hardware"))
    result = {"rate_per_second": RATE, "measured_calls_per_configuration": 2 * SAMPLES, "warmup_per_configuration": 2 * LANES,
              "workers": LANES, "machine": {"cpu": cpu, "affinity_cpus": len(os.sched_getaffinity(0)),
              "kernel": platform.release(), "arch": platform.machine(), "python": platform.python_version(),
              "rust": subprocess.check_output(["rustc","--version"], text=True).strip(),
              "agentgateway": json.loads(subprocess.check_output([gateway,"--version"]))},
              "dp_build": "cargo build --locked --release -p aip-gateway-dp --bin aip-gateway-dp",
              "sample_columns_ns": ["index","dispatch_from_origin","reply_from_origin","dispatch_to_reply","scheduled_to_reply"],
              "order": ["without_hook","with_hook","with_hook","without_hook"], "without_hook": baseline, "with_hook": guarded,
              "check_request": percentiles(decision), "check_request_ns": decision,
              "upstream_calls_including_warmup": len(calls), "signed_request_response_counts": receipts}
    added = guarded["scheduled_to_reply"]["p99_ms"] - baseline["scheduled_to_reply"]["p99_ms"]
    result.update(added_p99_ms=added, target_under_5_ms=added < 5)
    with path.open("x") as out:
        json.dump(result, out)
    print(json.dumps({k:result[k] for k in ("check_request","added_p99_ms","target_under_5_ms","signed_request_response_counts")}))

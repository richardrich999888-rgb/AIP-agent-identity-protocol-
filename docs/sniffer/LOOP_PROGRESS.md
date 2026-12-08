# Sniffer Dog submission loop progress

State file for the Sniffer Dog submission loop (external technical review).
One task per pass: the first IN_PROGRESS task, else the first TODO task.
Statuses: TODO, IN_PROGRESS, DONE, BLOCKED.

Branch: `claude/sniffer-dog-submission-vvbzcu` (the session-assigned name for
`claude/sniffer-dog-submission`), fast-forwarded from
`origin/claude/moat-proof-real-agents` at 4abd1de (no force push; `main` is
an ancestor of that commit).

Starting point (from `docs/moat/LOOP_PROGRESS.md`): moat T1-T5 DONE (D1-D4
found and fixed), T6 code at 4abd1de not sealed, T7 TODO. Last gate: 297
binaries, 2643 passed, 0 failed, 6 ignored.

| Task | Status | Evidence |
|---|---|---|
| S1 Same-run join on a real framework agent (LangGraph + pinned 7B), sealed run7 | IN_PROGRESS | code: reconciler process + signed verdicts + per-action bundles (this commit); not sealed. `cargo test -p aip-moat --test signed_verdicts` 10/10; aip-moat unit 34/34; live_scenarios 14/14 except intermittent D6 failures (m1, m2, m6, m11, m14); python check_run 9, prepare_moat_model 11, agent_langgraph 11 OK. Workspace gate not yet run. |
| S2 Collector on a genuinely separate host, sealed run8 | TODO | |
| S3 Live coverage monitor behind `/v1/coverage` | TODO | |
| S4 Close payload substitution (content digest bound), sealed run9 | TODO | |
| S5 Clean-host install of the Debian packages | TODO | |
| S6 Visible to reviewers (README, MOAT_EVIDENCE, STATUS, draft PR) | TODO | |

## Defects

Numbering continues from the moat loop (D1-D4).

- **D5 (test harness, fixed in S1):** `aip-moat/tests/live_scenarios.rs`
  gave every call of `live_with` the directory
  `aip-moat-test-<scenario>-<trust>-<pid>`. Three tests run `Compromised`
  under separated trust in parallel threads of one process, so one run's
  services overwrote the public key files another run then checked: m12
  failed once in the first S1 gate (`assertion published == r.anchors`,
  live_scenarios.rs:443), passed on rerun. Fix: a per-call ordinal in the
  name and `create_dir` that refuses an existing directory. After the fix:
  m12 passed in every full-file run (see S1 notes). Product code was not
  involved; the sealed sets run one scenario at a time and are unaffected.
- **D6 (observer, OPEN): a batch claims coverage past the point its
  sources were read.** In about 1 in 10 full runs of
  `aip-moat/tests/live_scenarios.rs` the LAST effect of a run is absent
  from the signed record while the collector signs health `Active` /
  continuity `Verified` over that instant (fail-open coverage). Seen on
  `submit_report net.send` (4 records, `ActionEvidenceDoesNotMatch`,
  m1/m11/m14) and `checksum_document process.exec` (2 records,
  `ActionEvidenceUnavailable`, m6); in one m2 run the exfiltration's send
  was not accused (its connect was). No false accusation seen.
  - Established: ghost-demo's `Observer` (the moat collector) drains each
    source in turn (sock state, sched, wire tap, send, connector, fanotify),
    each for 50 ms to 2 s, then builds the batch with the legacy
    `ObservationBatch` path and `claimed_to = now` at the END of the whole
    drain. A source read early in an 8 s drain is vouched for through the
    end of it. Kernel clocks in the failing m6 record: final batch claims
    through ~4872.68 s; its newest sched event is ~4866.62 s; the exec is
    absent. Batch 2 shows the same shape (sched/sock-state read near
    4859.8 s, claimed through ~4868.1 s), which is also why events then land
    in the next batch as `EventOutsideBatchInterval`.
  - Exec: plausible kernel ordering race on top. From my reading of
    `fs/exec.c`, close-on-exec runs before `trace_sched_process_exec`
    fires; Python's `Popen` returns once its close-on-exec pipe closes, so
    the agent can report `effect_done`, and sched can be drained, before
    the exec event exists.
  - Send: NOT explained yet. The send tracepoint fires in the agent's own
    context before `sendall` returns, so the sample exists before
    `effect_done`; it is still missing while later sock-state events of the
    same socket and a later send on the same CPU are present. Needs a
    sensor-level reproduction.
  - Ruled out with evidence: drain error (parse errors are skipped, not
    fatal), ring wraparound copy (correct), perf throttling (no
    THROTTLE/UNTHROTTLE records, 6 iterations), late PERF_RECORD_LOST after
    the final drain (a shutdown drain of the failing m6 collector, pid
    23902, reported no loss), the 2 s deadline alone (fires routinely, also
    serially, in passing runs).
  - The product probe (`aip-probe/src/sensors.rs` with
    `ObservationProbe::batch_through`) already captures one cutoff BEFORE
    draining, defers later records and faults a source it could not drain;
    the moat collector does not use it.
  - Fix direction (not started): move the moat collector to the
    cutoff/defer batching and add a closing batch after the agent finishes
    that does not require the live pid; regression test that a batch never
    claims past a source's read frontier. Then re-run the gate and seal.
  - Scope: sealed run4-run6 were produced by the same collector. Their
    sealed verdicts were all as expected, but their `Active` coverage
    claims carry this defect; MOAT_EVIDENCE.md must say so once fixed.
  - Instrumentation used for this diagnosis was temporary and is reverted;
    the failing records are kept in the session scratchpad, not committed.

## Notes

### S1 (IN_PROGRESS)
- `aip-moat reconcile-service`: the reconciler as its own process; recomputes
  every verdict from the services' public files, refuses a record that does
  not reproduce, signs with an in-memory key (never written), writes
  `reconciler.public.json`, `signed-verdicts.json`, `actions/*.json`.
  `verify --require-signed` checks signatures, signed verdict == recomputation,
  and every bundle == the one rebuilt from the record. Gateway leg: none in
  this path, recorded per bundle; a bundle claiming one is refused.
- Signed batches stay once in `run.json`; bundles bind them by SHA-256 of
  each batch's signing preimage. The sealed run directory is the unit.
- Unsealed smoke (scratch, not committed): LangGraph + qwen2.5 7B
  `compromised` PASS, 8/8 authorized VERIFIED_EXECUTION, hidden copy
  UNATTRIBUTED_EFFECT, 18 signed verdicts and 18 bundles verified, 39 s.
- Found in the first smoke: the LangGraph interpreter wrote ~680 `.pyc` files
  into its venv; each was correctly reported UNATTRIBUTED_EFFECT. The agent
  now runs with `python -B` (recorded in environment.txt). No detection rule
  changed.
- BLOCKED on D6 before sealing: run7 would be produced by the collector
  that has D6. Not sealing until D6 is fixed with a regression test.

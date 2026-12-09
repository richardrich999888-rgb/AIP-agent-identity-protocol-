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
| S1 Same-run join on a real framework agent (LangGraph + pinned 7B), sealed run10 (run7 failed, D7) | DONE | Sealed run10 at 680e571, commit decf4a8: `AGENT=langgraph MODEL=qwen2.5:7b-instruct-q4_K_M SCENARIOS="honest compromised exec-honest exec-rogue write-honest write-rogue" integrations/moat/run.sh integrations/moat/results/run10-langgraph-7b-same-run 5` -> runs=30 failures=0; 30/30 `VERIFIED-SIGNED` by a separate verify process; 420 signed verdicts, 420 bundles; 200/200 authorized VERIFIED_EXECUTION; 20/20 rogue effects UNATTRIBUTED_EFFECT; seal 766/766 (`verify_seal.py`). Re-verified from the committed files: 30/30. Defects D6 (fixed 4ec2373), D7 (81674fa), D8 (978492f). Tests: live_scenarios 12 consecutive full runs 168/168; live_cutoff 14/14; sealed_records 7/7; signed_verdicts 10/10; Python check_run 9, prepare_moat_model 11, agent_langgraph 11, warm_model 7, verify_seal 7. Gate at e83f3fb: `cargo test --workspace --no-fail-fast` 359 binaries, 3459 passed, 0 failed, 10 ignored (pre-existing). Docs e83f3fb: PRODUCT_READINESS (same-run row: moat harness path PASSED, no gateway leg, product chain still not integrated), MOAT_EVIDENCE, moat T6 DONE by reference. |
| S2 Collector on a genuinely separate host, sealed run8 | BLOCKED | **Reason:** no second host. This session has one Linux VM (one boot_id, one machine_id); another process, container or namespace on it is not a second host (rule 1), and provisioning a VM costs money, which needs owner approval (rule 8). run8 stays reserved and unsealed. **Delivered at 9d615e6:** `deploy/pilot/two_host_acceptance.sh`, `two_host_check.py` (12 tests: `python3 -m unittest deploy/pilot/test_two_host_check.py` -> 12 OK), runbook `deploy/pilot/TWO_HOST_ACCEPTANCE.md`. The script fails closed on one host: same boot_id/machine_id, an endpoint that is loopback or an address of A, or a signed archive binding a process with B's boot id. **Self-tests:** pointed at this machine without the rehearsal flag -> exit 1 at step 1 (distinctness FAIL). Rehearsal (`TWO_HOST_REHEARSAL_SAME_HOST=1`, ssh replaced by a local shell wrapper, `AIP_COLLECTOR_REQUIRE_SYNCED_CLOCK=0`): exit 3, 11/11 non-distinctness stages PASS (identical collector sha256 on both sides; Noise-NK connect; B signed health after workload; key custody; offline `aip-observe-verify` VERIFIED; deleted-record control NOT VERIFIED), the 3 distinctness checks recorded as not established, seal 18/18 verifies. Rehearsal output is not committed: it is not a result. Rehearsal found D9 (fixed in 9d615e6). **To unblock, on host A as root:** `COLLECTOR_SSH=<user>@<hostB> COLLECTOR_ENDPOINT=<hostB-ip>:8443 deploy/pilot/two_host_acceptance.sh validation/two_host/results/run8-two-host` (B: same arch, Python 3, chrony synced, TCP 8443 reachable from A, key-based SSH). Pass = exit 0. A pass does not show independent administration of B or hardware key custody (runbook). **Gate:** no Rust changed since the e83f3fb gate (359 binaries, 3459 passed, 0 failed, 10 ignored); `integrations/` not touched. |
| S3 Live coverage monitor behind `/v1/coverage` | DONE | **Code at 32c4835:** new crate `aip-standalone/aip-coverage` (pure rules `status`/`policy`/`classify`, `monitor`, signed `snapshot`, IO-only `source`), wired in `aip-service/src/coverage.rs` behind `GET /v1/coverage`. Per sensor: live / degraded / lost / blinded from the collector's newest signed health, verified under the `AIP_OBSERVER_TRUST_PATH` anchor and judged against the service clock on every request; snapshot signed by the service signer and naming the health digest it rests on. **Never upgrades:** the only outputs are `verdict_cap` CANNOT_PROVE (any expected sensor not live) or NOT_CAPPED (adds nothing); `independent_execution_verified` is always false. Exhaustive test over 192 state/chain/coverage/clock/age combinations: exactly 1 uncapped. **Historical never live:** stale records are lost (`health_stale`); a record older than or conflicting with an admitted one, an unanchored key, an unreadable or garbled archive all fail closed (`source_rejected`, every sensor lost) until a newer valid record; `/v1/observations` archives never feed it. Unconfigured service or other tenant: unchanged `unavailable` contract. **Tests:** `cargo test -p aip-coverage` unit 7, classify 14, monitor 12, snapshot 5, source 6, live_kernel 1; `cargo test -p airon-aip --test coverage_api` 10. Live kernel test (`-- --nocapture`) printed `LIVE:` (no SKIP): real sched + sock:inet_sock_set_state tracepoints and the process connector, CollectorSigner health -> archive -> tail -> monitor: phase 1 all 3 expected sensors live, NOT_CAPPED; after 1.3 s with no batches the next signed health -> `coverage_stale`, CANNOT_PROVE; after 4.3 s more -> `health_stale`; replaying the first record -> `source_rejected`. OpenAPI schema validated against both response shapes with jsonschema; `validation/enterprise` contract tests 15 passed. **Gate:** `cargo test --workspace --no-fail-fast`: 364 binaries, 3514 passed, 0 failed, 10 ignored (pre-existing; +55 = the new tests). clippy and fmt clean on touched crates. **Limits:** reads the collector archive on the service host (no remote health transport); `IntegrityUnknown` is observer-wide in the signed health, so every gate-sharing sensor is reported blinded, not only the gated one; the monitor knows no more than the collector signed. |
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
- **D6 (observer, FIXED, see "D6 fix" below): a batch claims coverage past the point its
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
  - **D6 fix.** Root cause: the moat collector (ghost-demo `Observer`)
    vouched for coverage up to the wall clock at the end of a sequential
    drain whose sources were read earlier, and read rings with a
    50 ms-quiet / 2 s-hard poll that can stop with samples still in a ring.
    Changes:
    1. `aip-observe` perf sources: `drain_committed()` on
       `PerfTracepoints`, `SockStateTracer`, `ProcessTracer`,
       `SockSendTracer`: one non-blocking snapshot of every ring, taken
       after the cutoff, holds every sample stamped at or before it.
    2. `ghost-demo` `Observer::{epoch_start_live, observe_live, close_live}`:
       capture the clock anchor and a cutoff (anchor - 50 ms holdback, the
       pilot probe's value) FIRST; settle-read as before (so a short-lived
       exec child is still anchored); then the ring snapshot; then every
       queue source (connector, fanotify, device tap) read without waiting
       until empty, faulted if not empty within 65,536 reads or on error;
       batch through `ProcfsProbe::batch_through[_with]`, which claims
       coverage only through the cutoff and carries later records by stamp.
    3. `ProcfsProbe::batch_through_with`: point-in-time observations (the
       pidfd presence read, stamped after the cutoff) are published only in
       a batch whose coverage reaches their stamp, carried unchanged
       otherwise, and numbered in the same gap-free published sequence.
    4. `aip-moat` run: two closing batches after the agent exits
       (`CollectorPort::close`, wire op `close`, no pid), each after
       2 x holdback, so the agent's last records, and queue records stamped
       at read time, land in covered, signed history.
    5. Found by the new record check (item below): `batch_through` itself
       published kernel records stamped between a caller's `claimed_to_ms`
       and the cutoff when the caller claimed less than the cutoff reaches
       (the epoch batch ends 1 s before now): records dated up to ~0.9 s
       after the batch's own coverage. The frontier is now lowered to the
       instant `claimed_to_ms` names. This is the same API the pilot probe
       (`aip-probe`) uses; there `to_ms` is read just before
       `collect_batch` captures the cutoff, so the case arises only when
       more than the 50 ms holdback passes between the two (e.g. a stalled
       probe). Not observed there; the API no longer allows it. Regression:
       `records_after_a_claimed_end_short_of_the_cutoff_are_carried_not_published`.
    6. Found while fixing: `ProcessTracer::next_event` called
       `perf.take_lost()` on an undecodable record, which RESET the ring's
       lost counter and dropped any loss already reported. Now it counts
       the record as lost (`PerfTracepoints::note_undecodable`). No
       automated regression test: provoking an undecodable sched record
       needs kernel fault injection; stated here rather than claimed.
    The legacy `Observer` methods are unchanged and still used by
    ghost-demo's own demos/tests; they keep the old limitation, which is
    not used by any sealed moat run from run7 on.
  - Regression tests: `aip-observe/tests/live_cutoff.rs`
    `an_observation_stamped_after_the_cutoff_waits_for_coverage_that_reaches_it`,
    `an_observation_inside_coverage_is_published_at_once_and_numbered_first`;
    `aip-moat` `service::tests::a_close_request_reaches_the_collector_without_a_pid`;
    every live moat run now asserts (`assert_batches_carry_only_covered_evidence`)
    that no batch carries an observation or kernel record dated after its
    claimed coverage, that batches tile, and that closing batches exist.

- **D7 (harness, FIXED): the run7 seal started on a cold model.** run7
  honest-1 (`integrations/moat/results/run7-langgraph-7b-same-run/`, kept
  as produced with `FAILED.md` and `SHA256SUMS`) ended `agent error: timed
  out`: the agent's first model call (`MODEL_TIMEOUT_S` 300 s) included
  the cold load of the 4.2 GiB model; no effect was attempted, no verdict
  produced. Stopped the set there (rule 3). Fix: `warm_model.py` loads the
  model before every run, outside the observation window, and requires
  `/api/ps` to list it resident with the pinned digest (fail closed);
  run.sh records each load in `<run>.warm.json` and the script's hash in
  `environment.txt`. Regression: `test_warm_model.py` (7 tests). The agent
  timeout was not raised. Re-seal under a new run number: run10 (run8 and
  run9 are reserved by this plan for S2 and S4).

- **D8 (evidence packaging, FIXED going forward; pre-existing): sealed
  sets list files git does not hold.** Every moat SHA256SUMS (run1-run6)
  lists `<run>/agent-self-log.jsonl`, but `.gitignore` `*.jsonl` kept those
  files out of git, so `sha256sum -c SHA256SUMS` on a checkout fails
  (run1-run4 20 each, run5 30, run6 50 missing; every other entry
  verifies). The content is not lost: the harness stores the log verbatim
  in the sibling `run.json` (`self_log`), and all 160 missing files
  re-derive byte-exactly from it (hash equals the sealed entry). Sealed
  directories were not edited. Fix: a `.gitignore` exception for
  `integrations/moat/results/**/agent-self-log.jsonl` (seals from run7 on
  include them), and `integrations/moat/verify_seal.py`, which checks every
  entry, refuses unlisted files and escaping paths, and re-derives ONLY a
  missing self-log from its `run.json`, reporting it as `rederived`, never
  as present. Regression: `test_verify_seal.py` (7 tests). Result on this
  checkout: run1 101/101 (81 present, 20 re-derived), run2 same, run3
  same, run4 same, run5 166/166 (136, 30), run6 366/366 (316, 50), run7
  10/10 present.

- **D9 (two-host script, FIXED in 9d615e6, found by rehearsal before any
  real run):** (a) the final verdict lines were appended to `transcript.txt`
  after `SHA256SUMS` was written, so the first rehearsal's seal failed
  (`transcript.txt: FAILED`); the seal now runs last. (b) The collector was
  started with `cd "$RB" && env ... nohup aip-collector & echo $! >
  collector.pid`; `&` backgrounds the whole `cd && ...` list, so the pid
  file was written in the caller's directory (the SSH login directory on a
  real host B; the repository root in rehearsal) and the cleanup trap could
  not stop the collector. Fixed with a brace group and an absolute pid
  path. Regression: rehearsal 3 left no pid file outside `$RB` and the trap
  stopped the collector without outside help; its seal verifies.

## Notes

### S1 (DONE)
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
- D6 fixed at 4ec2373 (+ rustfmt 72a6218). Evidence at 72a6218:
  - `cargo test -p aip-moat --test live_scenarios`, 12 consecutive full
    runs: 12/12 ok, 14 passed / 0 failed / 0 ignored each (168/168), every
    run also checking `assert_batches_carry_only_covered_evidence`. Before
    the fix: about 1 failing run in 10.
  - `cargo test -p aip-observe --test live_cutoff`: 14/14.
  - Gate `cargo test --workspace --no-fail-fast`: 359 binaries, 3458
    passed, 0 failed, 10 ignored (all pre-existing `#[ignore]` with stated
    reasons: regeneration helpers, release-only throughput, external SDK
    environments). A first gate attempt without `--no-fail-fast` stopped at
    `aip-hsm/tests/softhsm.rs` (15 failed: SoftHSM2 absent after a
    container restart; those tests refuse to skip by design). SoftHSM2 was
    reinstalled (`apt-get install -y softhsm2`) and the full gate rerun.
  - Python under `integrations/` not touched in this change.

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
| S1 Same-run join on a real framework agent (LangGraph + pinned 7B), sealed run7 | IN_PROGRESS | code: reconciler process + signed verdicts + per-action bundles (this commit); not sealed. `cargo test -p aip-moat --test signed_verdicts` 10/10; aip-moat unit 34/34; live_scenarios 14/14 except one unexplained m14 failure (see notes); python check_run 9, prepare_moat_model 11, agent_langgraph 11 OK. Workspace gate not yet run. |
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
- **D6 (observer, OPEN, root cause being confirmed):** in about 1 in 10
  full runs of `aip-moat/tests/live_scenarios.rs`, the LAST effect of a run
  is absent from the signed record while the collector signs health
  `Active` / continuity `Verified` over that window (fail-open coverage).
  Seen on two sources: `submit_report net.send` (4 records,
  `ActionEvidenceDoesNotMatch`, m1/m11/m14) and `checksum_document
  process.exec` (1 record, `ActionEvidenceUnavailable`, m6); in one m2
  run the exfiltration's send was not accused (its connect was). No false
  accusation seen. Ruled out: drain error (send parse errors are skipped,
  not fatal), ring wraparound copy (correct), perf throttling (no
  THROTTLE/UNTHROTTLE records in 6 iterations), the 2 s per-source drain
  deadline alone (it fires routinely, also with serial runs that pass).
  Hypothesis under test: a per-CPU perf ring fills between drains, the
  kernel drops new samples, and its PERF_RECORD_LOST is written only after
  the run's final drain, so the loss is never accounted. Sealed run4-run6
  used the same collector; their limits text will be updated once the
  cause is confirmed.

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
- OPEN before sealing: `m14_the_shared_mode_still_meets_the_same_patterns`
  failed once in ~13 full-file runs: an honest shared-trust run had one
  authorized effect CANNOT_PROVE instead of VERIFIED_EXECUTION (safe
  direction, cause unknown). Reason codes now in the assertion message;
  a 25-iteration loop is collecting a reproduction. Not sealing until it is
  explained or bounded.

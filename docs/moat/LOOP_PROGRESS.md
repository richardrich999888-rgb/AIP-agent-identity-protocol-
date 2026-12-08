# Moat loop progress

State file for the moat-completion loop. One task per pass, first TODO or
IN_PROGRESS first. Statuses: TODO, IN_PROGRESS, DONE, BLOCKED.

| Task | Status | Evidence |
|---|---|---|
| T1 Claim attribution by kernel time (D2) | DONE | fix 7c3ab0f; D3 found by run3 (de83491), fixed 9e6b95c; sealed run4 at 9e6b95c under stress-ng --cpu 0: `CPU_LOAD=0 integrations/moat/run.sh integrations/moat/results/run4-after-d3-under-load 5` -> runs=20 failures=0. Gate: 290 test binaries, 2590 passed, 0 failed, 6 ignored |
| T2 Move callers to reconcile_observation_against | DONE | see T2 notes; `cargo test -p aip-conformance` all green incl. tests/under_cover.rs 3/3 and matrix 8/8; gate 291 binaries, 2595 passed, 0 failed, 6 ignored |
| T3 Moat proof beyond TCP connect (exec, file write, payload send) | DONE | code b04b922, tool rename 6fa9006, sealed run5 at 6fa9006: `SCENARIOS="exec-honest exec-rogue write-honest write-rogue payload-honest payload-substituted" integrations/moat/run.sh integrations/moat/results/run5-exec-write-payload 5` -> runs=30 failures=0 (payload-substituted = pinned LIMIT, undetected). Live: 11/11; sealed_records 4/4; check_run 8/8 |
| T4 Separate trust (decision point, collector, verifier processes) | IN_PROGRESS | see T4 notes |
| T5 Phantom claim, or documented unreachability | TODO | |
| T6 Larger model and framework agent | TODO | |
| T7 Evidence visible to reviewers (README, PR description) | TODO | |

## Task definitions

See the loop prompt; "done when" criteria are reproduced per task below as
each is worked.

## Notes

### T4 (IN_PROGRESS)
- Code committed: dp-service / collector-service processes, keyless relay,
  verify --anchors-from; run.sh defaults to TRUST=separated.
- Still open: a sealed separated-mode set (all ten scenarios, 5 each), each
  verified from the services' own public files; then the docs.

### T3 (DONE)
- Honest and adversarial scenario per class in live_scenarios.rs (m6-m11,
  scripted planner) and run.sh (real LLM): exec (/bin/sh spawned by a tool
  authorized for sha256sum -> UNATTRIBUTED_EFFECT), file write (copy outside
  approved/ -> UNATTRIBUTED_EFFECT), payload send.
- Payload substitution to an authorized endpoint is NOT detected by any
  existing source (send authorizes the endpoint; tracepoint gives length,
  tap gives headers). m11 and check_run pin it as a LIMIT; 5/5 sealed runs
  show the received digest differs and the send verifies.
- Found on the way: run1-run3 do not reproduce under the D3 verifier
  (504de8e, sealed_records.rs); the 1B model ignores fetch-first ordering
  for a tool named archive_summary (renamed pre-seal, 6fa9006).

### T2 (DONE)
- Switched: ghost-demo `ExecutedNotExpected` (complete set known empty),
  ghost-demo `tests/live_coverage.rs` (expectations plumbed; new live `cs07`:
  unsupplied listed decision -> CANNOT_PROVE / ExpectedSetNotSupplied),
  aip-conformance `tests/universal.rs` (3 calls; fixtures hold no decision).
- Remaining claim-only calls, each justified in place: the definition;
  `aip-reconcile/tests/adversarial.rs` (pins that entry point's refusals,
  file header); `unattributed_under_cover.rs` uc01/uc09 (documents and
  guards both entry points); `corrective.rs` (now asserts the floor on both);
  `aip-conformance/tests/universal.rs` i07 (floor on the claim-only entry
  point). `aip-aibom/tests/no_second_architecture.rs` names it only in a
  forbidden-call list.
- Matrix: every domain's I07 cell cites
  `aip-conformance/tests/under_cover.rs::i07_an_effect_under_cover_of_an_authorized_call_is_unattributed`;
  new test `every_attribution_cell_cites_the_under_cover_case` failed before
  (Enterprise I07 cited only reconcile_observation), passes after; the witness
  guard now checks every cited test, not only the first.

### T1 (DONE)
- Done-when met: fixture test `aip-observe/tests/claim_by_kernel_time.rs`
  reproduced the misattribution (decision B instead of A) and passes after the
  fix (4 passed); extra-drain workaround removed from `aip-moat/src/run.rs`;
  run.sh 20/20 under `stress-ng --cpu 0`, sealed in
  `integrations/moat/results/run4-after-d3-under-load/`.
- First sealed attempt under load (run3) was 11/20 and is kept unedited: it
  exposed D3 (false accusation, batch interval vs kernel time), fixed in
  9e6b95c with fixture + live regression tests.
- Environment: model provisioning needed registry.ollama.ai; a personal cloud
  environment with the model hosts was created for this session. The
  provisioning script now passes the caller's proxy settings to the bootstrap
  pull (blob hashes still checked against the pinned manifest).

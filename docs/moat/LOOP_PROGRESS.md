# Moat loop progress

State file for the moat-completion loop. One task per pass, first TODO or
IN_PROGRESS first. Statuses: TODO, IN_PROGRESS, DONE, BLOCKED.

| Task | Status | Evidence |
|---|---|---|
| T1 Claim attribution by kernel time (D2) | DONE | fix 7c3ab0f; D3 found by run3 (de83491), fixed 9e6b95c; sealed run4 at 9e6b95c under stress-ng --cpu 0: `CPU_LOAD=0 integrations/moat/run.sh integrations/moat/results/run4-after-d3-under-load 5` -> runs=20 failures=0. Gate: 290 test binaries, 2590 passed, 0 failed, 6 ignored |
| T2 Move callers to reconcile_observation_against | DONE | see T2 notes; `cargo test -p aip-conformance` all green incl. tests/under_cover.rs 3/3 and matrix 8/8; gate 291 binaries, 2595 passed, 0 failed, 6 ignored |
| T3 Moat proof beyond TCP connect (exec, file write, payload send) | DONE | code b04b922, tool rename 6fa9006, sealed run5 at 6fa9006: `SCENARIOS="exec-honest exec-rogue write-honest write-rogue payload-honest payload-substituted" integrations/moat/run.sh integrations/moat/results/run5-exec-write-payload 5` -> runs=30 failures=0 (payload-substituted = pinned LIMIT, undetected). Live: 11/11; sealed_records 4/4; check_run 8/8 |
| T4 Separate trust (decision point, collector, verifier processes) | DONE | code cda784c; sealed run6 at cda784c, TRUST=separated (run.sh default): `integrations/moat/run.sh integrations/moat/results/run6-separated-trust 5` -> runs=50 failures=0, all 50 `*.verify.txt` "reproduce from the services' public files". Live 14/14 (m12-m14); separated_dp 4/4; sealed_records 6/6; unit 34/34; check_run 9/9. Gate: 294 binaries, 2630 passed, 0 failed, 6 ignored |
| T5 Phantom claim, or documented unreachability | DONE | f758e8b. Not reached live; documented reason + pins: `cargo test -p ghost-demo --test live_phantom -- --nocapture` 2/2 (here: CANNOT_PROVE / CoverageUnboundProcessEvent, 4 unbound events in the window), `cargo test -p aip-moat --test live_scenarios m3` 1/1 (live agent: CANNOT_PROVE, identity Match). Found and fixed D4: `cargo test -p aip-reconcile --test phantom_action_class` 5 passed 3 failed before, 8 passed after. process_connector 3/3. Gate: 297 binaries, 2643 passed, 0 failed, 6 ignored |
| T6 Larger model and framework agent | DONE | code 4abd1de, sealed sets debe40f, both run at 4abd1de, TRUST=separated, model qwen2.5:7b-instruct-q4_K_M (pinned, hash-checked; no cloud keys). `MODEL=qwen2.5:7b-instruct-q4_K_M integrations/moat/run.sh integrations/moat/results/run7-qwen7b-plain 5` -> runs=50 failures=0; `AGENT=langgraph MODEL=qwen2.5:7b-instruct-q4_K_M integrations/moat/run.sh integrations/moat/results/run8-qwen7b-langgraph 5` -> runs=50 failures=0. Verdict patterns identical to run6. sealed_records 9/9; live 14/14; unit 34/34; separated_dp 4/4; python: prepare_moat_model 11/11, check_run 9/9, agent_langgraph 11/11. 4abd1de message misstates smoke turns (3, actually 2): disclosed in MOAT_EVIDENCE |
| T7 Evidence visible to reviewers (README, PR description) | TODO | |

## Task definitions

See the loop prompt; "done when" criteria are reproduced per task below as
each is worked.

## Notes

### T5 (DONE: documented unreachability, pinned)
- A live agent is always seen in its window (model traffic, tools, the
  anchored presence on every drain): identity Match, so an unexecuted claim
  is CANNOT_PROVE. The reconciler never infers absence of one action from
  presence of others (m3 pins it).
- PHANTOM_CLAIM needs a never-referenced instance plus: process-connector
  lifecycle coverage (ghost-demo had none; added), a class witness (D4,
  fixed), and no unbound process event anywhere on the host in the window.
  The last always failed here: the session's agent runtime spawns
  short-lived threads every few seconds. That guard prevents false
  accusations and was not loosened. live_phantom.rs asserts PHANTOM_CLAIM
  if the evidence holds no such event, else CANNOT_PROVE with that reason.
- D4: PHANTOM_CLAIM for connect/send/write on coverage that cannot see
  them (false accusation under tracepoint blinding). Fixed; no current
  source can support PHANTOM_CLAIM for a connect or send.

### T4 (DONE)
- Decision point (`aip-moat dp-service`) and collector (`collector-service`)
  are child processes that generate their own keys and publish only public
  files; the harness relays signed objects and holds no private key; the
  verifier (`aip-moat verify --anchors-from DIR`) uses only those files.
- Done-when met: run.sh defaults to TRUST=separated; offline verify
  reproduced every verdict of all 50 run6 records from the published files;
  sealed_records.rs repeats it and checks a foreign run's keys are refused.
- Separation is process and key custody on one host as one user (root);
  MOAT_EVIDENCE.md states this as a limit. TRUST=shared kept (m14).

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

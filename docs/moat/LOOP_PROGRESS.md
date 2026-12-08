# Moat loop progress

State file for the moat-completion loop. One task per pass, first TODO or
IN_PROGRESS first. Statuses: TODO, IN_PROGRESS, DONE, BLOCKED.

| Task | Status | Evidence |
|---|---|---|
| T1 Claim attribution by kernel time (D2) | DONE | fix 7c3ab0f; D3 found by run3 (de83491), fixed 9e6b95c; sealed run4 at 9e6b95c under stress-ng --cpu 0: `CPU_LOAD=0 integrations/moat/run.sh integrations/moat/results/run4-after-d3-under-load 5` -> runs=20 failures=0. Gate: 290 test binaries, 2590 passed, 0 failed, 6 ignored |
| T2 Move callers to reconcile_observation_against | TODO | |
| T3 Moat proof beyond TCP connect (exec, file write, payload send) | TODO | |
| T4 Separate trust (decision point, collector, verifier processes) | TODO | |
| T5 Phantom claim, or documented unreachability | TODO | |
| T6 Larger model and framework agent | TODO | |
| T7 Evidence visible to reviewers (README, PR description) | TODO | |

## Task definitions

See the loop prompt; "done when" criteria are reproduced per task below as
each is worked.

## Notes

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

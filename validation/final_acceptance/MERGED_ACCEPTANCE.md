# Merged-source acceptance — `fix/vanian-final-e2e-recovery`

This record covers the merge of the 32 PR #8 commits that landed after the
PR #12 recovery line integrated PR #8 at `d6eb35e4`. It states what was
executed **at the merged source** and nothing else. Every earlier pass on
either parent line describes its own recorded source and is not evidence for
this one.

## Sources

| Role | Ref | SHA |
|---|---|---|
| Base (PR #12 recovery, carries PR #11 head `a933fdc3`) | `origin/fix/vanian-end-to-end-green` | `4d0ce1e3` |
| Merged in (PR #8 head) | `origin/integration/snifferdog-complete-enterprise-validation` | `33663b9c` |
| Merge base | — | `d6eb35e4` |
| Target of the repair PR | `integration/vanian-enterprise-service-delivery` | `a933fdc3` |

Why the base is PR #12 rather than raw PR #11: PR #12 already performed the
merge of PR #8's `64e3cd05` and 23 further reconciliation commits onto PR #11
(`a933fdc3` is its ancestor). Redoing that from raw PR #11 would have
duplicated reviewed work. What was genuinely outstanding was PR #8's later 32
commits (`7625b1d6` → `33663b9c`).

## Conflict resolutions — what each side guaranteed, and what survived

Ten files conflicted. The security-relevant ones were resolved by keeping
**every** property either side guaranteed, not by preferring a side.

### `aip-probe/src/sensors.rs` — `collect_batch`

| Property | Source | Kept |
|---|---|---|
| One conservative cutoff captured **before** any source is drained; batch published through it (`batch_through`) | PR #12 | yes |
| A full live buffer or a reached per-cycle cap is a **recorded source fault**, not a quiet queue | PR #12 | yes |
| A mechanism is declared `Verified` only when fully drained with zero loss | PR #12 | yes |
| Per-cycle integrity declaration for every perf tracepoint (foreign-eBPF gate path) | both | yes |
| A source **read error poisons the run**: nothing published, restart gets a new run ID, no backfill | PR #8 | yes |
| Bounded exec rendezvous into the same unsent batch | PR #8 | yes |
| `collect_batch` returns `Result` | PR #8 | yes |

**One deliberate semantic choice.** On a read error PR #12 withdrew that
mechanism's capability and continued; PR #8 refuses the whole run. Both are
honest. PR #8's rule was taken because its durable spool and new-run-ID restart
are built on it, and it is the stricter of the two.

**One defect the textual merge would have introduced, and was fixed.** PR #8's
rendezvous ingested up to 256 events **without** PR #12's live-buffer bound,
which would have violated PR #12's invariant that a full buffer is a recorded
fault rather than an overflow. The rendezvous now checks the same bound before
every ingest, records a fault and stops with `ExecRendezvousStop::CapacityExhausted`.

### `aip-probe/src/main.rs`

PR #8's durable-spool loop (the "Phase 1.x" buffering PR #12's own comment
deferred) is the base. Two PR #12 changes were carried onto it:

- the `enroll --probe-id ID --key-path PATH` subcommand, which the packaged
  runbook (`deploy/enterprise/runbooks/OPERATIONS.md`) invokes;
- **advance the window to the batch's published close**, not the local clock.
  PR #8's loop still had `window_open = window_close`, the defect PR #12 fixed
  in `7710c6f4`: with a conservative cutoff, the held-back tail would otherwise
  be claimed by no batch.

All four subcommands have live callers and are retained.

### `validation/enterprise/prepare_local_model.py`

PR #12 strengthened llama verification (exact 860-byte manifest, schema and
media-type check, bounded immutable fetch before any weights, every blob's
length and SHA-256). PR #8 added reviewed Qwen profiles. Both kept.

- The Qwen3 profile now carries an **859-byte** manifest pin, verified from the
  committed original at
  `validation/enterprise/results/OPEN_SOURCE_AGENTS_20261101/candidate-model-review/qwen3-4b-instruct-2507-q4_K_M.manifest.json`
  (SHA-256 matches the profile pin; schema 2; docker v2 media type).
- The Qwen2.5-coder-1.5b profile has **no** recorded manifest, so its length is
  not pinned. Its SHA-256 pin, schema check and every-blob check still apply.
- **Defect the auto-merge introduced silently, fixed:** `main()` called
  `fetch_reviewed_manifest()` with no profile, so a Qwen run would have fetched
  and recorded the **llama** manifest as its reviewed source. It now fetches the
  selected profile's own document, and only where a content-addressed route was
  reviewed (llama); Qwen keeps PR #8's behaviour of relying on the post-pull
  binding check.

### `deploy/enterprise/linux/package.py`

PR #12's shared `render_unit()` and PR #8's AppArmor full-sensor approval gate
are both kept. The approved full-sensor unit is installed exactly as approved,
never re-rendered, because its bytes are checked against operator-approved
digests. A first resolution made `unit` bytes where PR #8's receipt code
digests `unit.encode()`; `test_packaging.py` caught it (6 failures) and it was
fixed before commit.

### Others

- `aip-nexora/tests/binding.rs` — both sides fixed the same same-millisecond
  fixture collision. PR #12's `max(a.at, b.at) + 1` was kept because it can
  never precede the second signer's own last emission.
- `aip-probe/tests/live_sensors.rs` — PR #12's `collect_until` was kept: the
  conservative cutoff can legitimately hold an event back into a later batch,
  so a single-call test would be flaky against the merged sensor.
- `.github/workflows/same-run-validation.yml` — PR #8's trigger paths are a
  strict superset; both the TypeScript client build and the optional
  governance preparation are kept.
- `docs/enterprise/{END_TO_END_VALIDATION,PRODUCTION_GAPS}.md` — both lines'
  recorded results kept, each labelled with its own source; neither is
  presented as a result for the merged source.

## Executed at the merged source (local, Linux 6.18.44, uid 0, x86_64)

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | PASS |
| `cargo build --locked` — probe, observe, collector, mcp-gateway, nexora | PASS |
| `cargo test -p aip-probe` | PASS — 74 (61 lib, 1 cli, 6 enrollment, 6 live) |
| `aip-probe` live fanotify / AF_PACKET tests | **genuinely executed** (no `SKIPPED` line under `--nocapture`) |
| `cargo test -p aip-nexora` | PASS — 197 |
| `cargo test -p aip-observe` | PASS — all targets; `cgroup_wire`, `continuity_runtime` compile to 0 tests on this host |
| `cargo test -p aip-collector` | PASS — 31 |
| `cargo test -p aip-mcp-gateway` | PASS — 46, including `tests/assurance.rs` 12 |
| `cargo test -p airon-aip --test enterprise_api` | 14 PASS, **2 IGNORED** (real Python/MCP/Node client tests — not run here; see below) |
| `validation/enterprise/same_run_controls_test.py` | PASS — 11 |
| `validation/enterprise/test_packaging.py` | PASS — 36 (+80 subtests), after the fix above |
| `validation/rbi_demo/test_public_export.py`, `test_run.py` | PASS — 6; 20 (+24 subtests) |
| `validation/security/test_scanner_controls.py` | **BLOCKED** — 9 of 10 need `gitleaks` / `helm`, not installed here; the tests refuse rather than pass |

## Not executed at the merged source

- The two ignored real-client service tests.
- The workspace-wide clippy and test suite.
- `same_run_validation.py` end to end (needs the pinned Ollama runtime and model;
  `registry.ollama.ai` is refused by this environment's network policy).
- Any GitHub Actions workflow.
- Any customer installation.

These are tracked as open, not assumed.

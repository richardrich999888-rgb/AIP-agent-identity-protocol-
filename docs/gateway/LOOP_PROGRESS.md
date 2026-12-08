# VANIAN Gateway build loop

Base: `origin/claude/sniffer-dog-submission-vvbzcu` at `3acd02552150e2c5f683baa17c8c7751328fbc43`. Work branch: `claude/vanian-gateway`.

| Task | Status | Acceptance |
| --- | --- | --- |
| G0 — Read and pin | BLOCKED | Pin both upstreams and the gateway image. Document ExtMcp from source. Add notices and a CycloneDX SBOM step. |
| G1 — Data structures | TODO | Five canonical record types, golden vectors, reason codes and a decoder fuzz target. |
| G2 — Smallest end-to-end | TODO | One real agent and tool, a working ExtMcp service, signed receipts and a one-command demonstration. |
| G3 — AIP authorisation | TODO | Bind real AIP authority to verified identity. All six failure cases close. |
| G4 — Inventory and fingerprints | TODO | Collect tools/list, store fingerprints and block changed tools pending reapproval. |
| G5 — Scanner approval | TODO | YARA-only sidecar with verified egress isolation, signed approvals, clean and poisoned fixtures. |
| G6 — Policies | TODO | Sign, simulate, activate and roll back versioned policies. Record the decision in each receipt. |
| G7 — Evidence and reconciliation | TODO | Verify bundles offline and retain the direct-call and payload-mismatch evidence. Check D6 before sealing. |
| G8 — Performance | TODO | Measure p50, p99 and throughput with and without ExtMcp. Report the 100 calls/s loopback result. |
| G9 — Console read API | TODO | Contract-tested read endpoints and seven screens driven by real traffic on the separate console branch. |

## Pass 1 — G0

The gateway release, scanner pin, source review, notices and SBOM step are implemented. The workspace gate below blocks acceptance. G1 is the next feature task once the shared gate passes.

| Published commit | Change |
| --- | --- |
| `59d37d4d6979eff6f69559cf169f65e96c166a1e` | Initialize the ledger on the requested base with every task TODO. |
| `aa06cd2f62ca0dd6c29f2b1c96681fd67ee4636a` | Pin the inputs and document the deployed ExtMcp contract. |
| `git log -1 --format=%H -- docs/gateway/evidence/g0` | Identify the evidence commit without embedding its own hash. |

GitHub published these commits on `claude/vanian-gateway` with the expected previous head and a fast-forward update. The owner approved Codex attribution for this session.

### Supply-chain checks

- `docker-compose -f deploy/gateway/compose.json config --images` (Docker Compose v5.8.1) returned one image. `crane digest ghcr.io/agentgateway/agentgateway:v1.8.1` returned the index digest in that file. The tag and digest resolve to the same release commit on Linux amd64 and arm64. Registry commands are in [the upstream notes](UPSTREAM_NOTES.md#revisions-used-for-this-review) and [their output](evidence/g0/pin-verification.txt).
- `python3 deploy/gateway/sbom.py ../work/sbom-g0` with Syft 1.57.2 produced two CycloneDX 1.7 reports. The [amd64 gateway image inventory](evidence/g0/agentgateway.cdx.json.gz) contains 69 components. The [scanner source inventory](evidence/g0/mcp-scanner-source.cdx.json.gz) contains 150. The evidence files preserve this run's report identifiers and timestamps. Repeating the command requires a fresh output directory.
- D6 is marked **FIXED** in the actual base revision. Its log identifies the fix, regression runs and prior workspace gate. G7 still needs its own integration and sealing evidence. [Base log](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/blob/3acd02552150e2c5f683baa17c8c7751328fbc43/docs/sniffer/LOOP_PROGRESS.md#L159-L172)

### Workspace gate

Debian 13, x86_64, cargo/rustc 1.100.1, Clippy 0.1.100. Commands ran from the workspace root with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`. The runner lacked sudo and a cgroup v2 mount, so the CI wrapper `bash validation/ci/with_cgroup.sh cargo test --workspace --locked --no-fail-fast` exited 127 before running a binary. The direct workspace invocation below exercised the tests.

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Exit 0. |
| `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` | Exit 101, two existing moat diagnostics. [Full log](evidence/g0/clippy.txt.gz) |
| `cargo test --workspace --locked --no-fail-fast` | Exit 101. 302 test binaries and 54 doctest targets. **3,372 passed, 86 failed, 10 ignored** across both groups. Thirteen binary targets failed. [Full output](evidence/g0/workspace-tests.txt.gz) |
| `cargo test --locked -p aip-hsm --test softhsm` | Re-run with both the real SoftHSM2 utility and AIP pointed at the same module: 1 binary, 15 passed, 0 failed, 0 ignored. [Re-run](evidence/g0/softhsm-retry.txt.gz) |
| Gateway service integration tests | 0 binaries at G0. The service is introduced in G2. |

Of the 86 failures, 66 were in the edge harness and its callers, four were in the ghost-demo verifier helper, 15 were in SoftHSM2 setup, and one was in the kernel XDP verifier test. The targeted HSM re-run is separate from the workspace totals. No Rust source, test, Cargo manifest or lockfile differs from the base in this pass.

To audit the counts directly:

```sh
python3 - <<'PYCOUNT'
import gzip
import re

with gzip.open("docs/gateway/evidence/g0/workspace-tests.txt.gz", "rt") as f:
    log = f.read()
totals = re.findall(r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", log, re.M)
print("binaries", len(re.findall(r"^ +Running ", log, re.M)))
print("doctest targets", len(re.findall(r"^ +Doc-tests ", log, re.M)))
print("passed, failed, ignored", [sum(map(int, column)) for column in zip(*totals)])
PYCOUNT
```

The full workspace invocation used Debian SoftHSM2 2.6.1-3 in a user directory, with `AIP_PKCS11_MODULE` pointing to its real shared library and its utility on PATH. The utility independently looked for its module under `/usr/lib` and failed its 15 tests. For the isolated re-run, the utility received `--module "$AIP_PKCS11_MODULE"` through a PATH wrapper. No mock or test change was involved. On a system-wide Debian installation, the packaged default resolves directly.

## Defects

- **G-D1, OPEN.** Clippy 0.1.100 on rustc 1.100.1 rejects two existing uses of `chunks_exact` in `aip-standalone/aip-moat/src/protocol.rs` at lines 218 and 271. Reproduce with the Clippy command above.
- **G-D2, OPEN.** The edge harness locates sibling binaries relative to the running test executable. Cargo 1.100.1 ran test binaries from `target/debug/build/<package>/<hash>/out/`. Nested Cargo builds succeeded, but the harness looked in that directory for the observer and workload executables and failed. See `aip-standalone/aip-edge/src/transport.rs:247–294`. Reproduce with `cargo test --locked -p aip-edge --test end_to_end` using the same toolchain.
- **G-D3, OPEN.** The ghost-demo verifier test helper derives the Cargo profile from the test executable's parent layout. On Cargo 1.100.1 it passed a build hash as the profile. The first nested build failed and three further tests encountered the poisoned initialization. See `aip-standalone/ghost-demo/tests/live_nexora.rs:49–85`. Reproduce with `cargo test --locked -p ghost-demo --test live_nexora`.
- **G-D4, BLOCKED on a suitable kernel runner.** One XDP verifier test expected EACCES from the verifier and observed EPERM at program load. The runner had an empty effective capability set. This run supplies no verifier verdict for that assertion. Reproduce with `cargo test --locked -p aip-observe --test gate10_xdp_evaluation`. See `aip-standalone/aip-observe/tests/gate10_xdp_evaluation.rs:305–336`.

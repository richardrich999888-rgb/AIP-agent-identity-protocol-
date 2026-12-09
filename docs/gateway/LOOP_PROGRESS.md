# VANIAN Gateway build loop

Base: `origin/claude/sniffer-dog-submission-vvbzcu` at `3acd02552150e2c5f683baa17c8c7751328fbc43`. Work branch: `claude/vanian-gateway`.

| Task | Status | Acceptance |
| --- | --- | --- |
| G0 — Read and pin | BLOCKED | Pins, source notes, notices and CycloneDX reports verified. G-D7 remains open. The enabled Kubernetes probe has three HIGH findings. Its historical render has four. |
| G1 — Data structures | DONE | Five canonical record types, golden vectors, reason codes and a decoder fuzz target. |
| G2 — Smallest end-to-end | DONE | One real agent and tool, a working ExtMcp service, signed receipts and a one-command demonstration. |
| G3 — AIP authorisation | DONE | Bind real AIP authority to verified identity. All six failure cases close. |
| G4 — Inventory and fingerprints | DONE | Collect tools/list, store fingerprints and block changed tools pending reapproval. |
| G5 — Scanner approval | DONE | YARA-only sidecar with verified egress isolation, signed approvals, clean and poisoned fixtures. |
| G6 — Policies | DONE | Sign, simulate, activate and roll back versioned policies. Record the decision in each receipt. |
| G7 — Evidence and reconciliation | DONE | Verify bundles offline and retain the direct-call and payload-mismatch evidence. Check D6 before sealing. |
| G8 — Performance | DONE | Measure p50, p99 and throughput with and without ExtMcp. Report the 100 calls/s loopback result. |
| G9 — Console read API | DONE | Contract-tested read endpoints and seven screens driven by real traffic on the separate console branch. |

The gateway implementation is on [draft PR 34](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/34). The console implementation is on [its separate branch](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/tree/claude/console-gateway-live). The open G0 release gate is G-D7. The fresh host-scoped Sniffer Dog probe render produces three Trivy HIGH findings. The October evidence retains its fourth finding. The implementation and measurement results for G1–G9 are recorded below. Acceptance does not certify an institution's deployment.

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

- **G-D1, FIXED in pass 2.** Clippy 0.1.100 on rustc 1.100.1 rejects two existing uses of `chunks_exact` in `aip-standalone/aip-moat/src/protocol.rs` at lines 218 and 271. Reproduce with the Clippy command above.
- **G-D2, FIXED in pass 2.** The edge harness locates sibling binaries relative to the running test executable. Cargo 1.100.1 ran test binaries from `target/debug/build/<package>/<hash>/out/`. Nested Cargo builds succeeded, but the harness looked in that directory for the observer and workload executables and failed. See `aip-standalone/aip-edge/src/transport.rs:247–294`. Reproduce with `cargo test --locked -p aip-edge --test end_to_end` using the same toolchain.
- **G-D3, FIXED in pass 2.** The ghost-demo verifier test helper derives the Cargo profile from the test executable's parent layout. On Cargo 1.100.1 it passed a build hash as the profile. The first nested build failed and three further tests encountered the poisoned initialization. See `aip-standalone/ghost-demo/tests/live_nexora.rs:49–85`. Reproduce with `cargo test --locked -p ghost-demo --test live_nexora`.
- **G-D4, VERIFIED on native Linux in pass 2.** One XDP verifier test expected EACCES from the verifier and observed EPERM at program load. The runner had an empty effective capability set. This run supplies no verifier verdict for that assertion. Reproduce with `cargo test --locked -p aip-observe --test gate10_xdp_evaluation`. See `aip-standalone/aip-observe/tests/gate10_xdp_evaluation.rs:305–336`.

## Pass 2 — G0 gate repairs and native qualification

[Draft PR #34](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/34) targets the Sniffer Dog branch. The updated base at `2a8c41b3434ba29e8a06d7a41b849b72b2b05b32` was merged into the gateway work branch. The checked gateway source head is `f4541ffbadb7cd600c71d68fcba9107b6699735b`. GitHub’s PR test merge `ecf014d70f3e6a5ffbbb01ccab4908a6a26cef99` and the source head both resolve to tree `70a6d92c3bf3c118ff4480fc1725c430e3dae300`.

| Published commit | Change |
| --- | --- |
| `02da85c5f4582962fa0ac37c03e8a241e98f8a76` | Use fixed-size byte chunks in the moat decoder and cover a non-ASCII boundary. |
| `6443fcf9f5dca6bc13c3badd05f4ee79911a0995` | Resolve the observer and workload paths from Cargo build artifacts. |
| `1c812becf979753fe6a55ce6537cc33709d426fe` | Locate the ghost-demo offline verifier from Cargo output. |
| `35a763313073876f22420faaefe786c7bdf8d619` | Bring in the updated base and format the incoming seal assertions. |
| `f4541ffbadb7cd600c71d68fcba9107b6699735b` | Make the polling blind-spot assertion independent of a port-number collision in unrelated signed fields. |

### Local commands and counts

The Rust toolchain and build environment are the same as pass 1. Both full workspace invocations below used the real SoftHSM2 module. All 15 HSM tests passed in each run. The PATH wrapper and its shared library can be replaced with a system-wide Debian SoftHSM2 installation.

```sh
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
export AIP_PKCS11_MODULE="$(realpath ../work/softhsm/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so)"
export PATH="$(realpath ../work/bin):$PATH"
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --locked --no-fail-fast
```

| Check | Result |
| --- | --- |
| Formatting and Clippy on the checked head | Both exited 0. Cargo printed two existing unused-dependency manifest warnings. |
| Workspace on `1c812be` | 302 test binaries and 54 doctest targets. 3,458 passed, 1 failed, 10 ignored. [Output](evidence/g0-repair/local-workspace.txt.gz) |
| Workspace after base sync, on `f4541ff` | 302 test binaries and 54 doctest targets. 3,459 passed, 1 failed, 10 ignored. The local kernel denied BPF load before verifier execution. [Output](evidence/g0-repair/local-synced-workspace.txt.gz) |
| `cargo test --locked -p aip-moat --lib` | 1 binary, 36 passed. |
| `cargo test --locked -p aip-edge --test end_to_end` | 1 binary. Before 0 passed and 14 failed. After 14 passed. |
| `cargo test --locked -p ghost-demo --test live_nexora` | 1 binary. Before 2 passed and 4 failed. After 6 passed. |
| Same two Cargo integration targets with `CARGO_TARGET_DIR="$(realpath ../work/pass2-relocated/final)"` and `CARGO_BUILD_BUILD_DIR="$(realpath ../work/pass2-relocated/build)"` | 2 binaries, 20 passed. [Targeted outputs](evidence/g0-repair/targeted-runs.txt.gz) |
| `cargo test --locked -p aip-moat --test sealed_records` | 1 binary, 7 passed. |
| `cargo test --locked -p aip-observe --test blind_spots` | Deterministic collision on the old assertion failed once. Corrected suite ran 1 binary with 9 passed. [Before and after](evidence/g0-repair/pr-repairs.txt.gz) |
| Gateway decision-service integration tests | 0 binaries. The service is scheduled for G2. |

### GitHub-hosted qualification

The [P0-048 native Linux run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48147499192) executed the checked head and passed all ten required cases, including both XDP verifier cases. The unmodified workflow contains the exact privilege setup and invocation. The archive reports this source commit and its 19 manifest entries verify. SHA-256 of the [downloaded artifact](evidence/g0-repair/native-qualification.zip) is `809e86f7e2f11c984d071452619377afde8a7acaa7c3371ea2f4f21d733b8219`. Verify from the repository root with:

```sh
tmpdir=$(mktemp -d)
unzip -q docs/gateway/evidence/g0-repair/native-qualification.zip -d "$tmpdir"
(cd "$tmpdir/p0-native-evidence" && sha256sum -c SHA256SUMS)
```

The [hosted Rust quality job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48147499099/job/147765340263) passed formatting, Clippy, and both workspace profiles. Counts below include doctests. [Retained commands and per-target totals](evidence/g0-repair/hosted-quality-targets.txt.gz)

| Hosted command | Test binaries | Doctest targets | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: | ---: | ---: |
| `bash validation/ci/with_cgroup.sh cargo test --workspace --locked --no-fail-fast` | 302 | 54 | 3,460 | 0 | 10 |
| `bash validation/ci/with_cgroup.sh cargo test --workspace --release --locked --no-fail-fast` | 302 | 54 | 3,462 | 0 | 8 |
| `bash validation/ci/with_cgroup.sh cargo llvm-cov --locked --workspace --lcov --output-path lcov.info` | 302 | 0 | 3,458 | 0 | 8 |

The PostgreSQL integration, Python SDK, RED suite, coverage, genuine-agent execution, Agent Zero, real-agent contracts and RBI rehearsal also passed. The overall CI and Security workflows failed on G-D7 and G-D8 below. G0 stays **BLOCKED** under the pass’s any-failure rule. The required Rust workspace checks are green on the qualified host. G1 remains TODO. Resolve the dependency findings and establish a disposition for the historical Helm evidence before treating the PR as green.

### Further defects found by PR checks

- **G-D5, FIXED.** Rustfmt rejected the newly inherited seal assertions in the first PR merge tree. The workspace format check passes after the base sync and all seven seal tests pass.
- **G-D6, FIXED.** The historical polling test searched all serialized evidence for the hexadecimal digits of the listener port. A collision in unrelated signed metadata caused the coverage failure. The test now exercises that collision explicitly and checks the signed observation fields and process identity directly.
- **G-D7, OPEN.** Trivy returned four HIGH findings in `validation/enterprise/results/HELM_20261028T103133Z/template-enabled.yaml` at lines 33 and 43. Rule IDs are KSV-0009, KSV-0010, KSV-0118 and KSV-0121. The archived template has the same Git blob on the base and gateway branches. [SARIF archive](evidence/g0-repair/trivy.zip) · [Security run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48147499071)
- **G-D8, FIXED in the dependency repair below.** `cargo audit --ignore RUSTSEC-2026-0097` reported five vulnerabilities. `cargo deny check` failed on those five and one unmaintained dependency. The six denied advisories were RUSTSEC-2026-0543, -0620, -0626, -0649, -0650 and -0659. The base locks the same affected versions. Both checks used the repository's existing policy. [Findings](evidence/g0-repair/cargo-security-findings.txt.gz) · [CI job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48147499099/job/147765340260)

## Pass 3 — G1 records

Published record implementation `e8fc1f70be8f27c28e9558a0122355f88fb8b66d`. The five tagged golden vectors and receipt decoder live in `aip-standalone/aip-gateway`. `cargo fmt --all -- --check` and `cargo clippy --workspace --locked --all-targets --all-features -- -D warnings` both passed. `cargo test -p aip-gateway --locked` ran 2 binaries and 1 doctest target, 7 passed, 0 failed, 0 ignored. There is no service binary at G1. [Output](evidence/g1/records.log.gz)

On nightly 1.102.0 (3839a756d), cargo-fuzz 0.13.2 completed 10,000 seeded iterations on a working copy of the five vectors. The sandbox disallows LeakSanitizer’s process inspection at exit. The first invocation returned 1 after the iterations. Repeating with address checking and leak detection disabled returned 0. From the crate directory run `ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run receipt_decoder "$CROOT" -- -seed=1 -runs=10000 -max_len=262145` with `CROOT` a fresh copy of `tests/vectors`. [First output](evidence/g1/local-fuzz-lsan.log.gz) · [Second output](evidence/g1/local-fuzz-asan.log.gz)

G1 awaits the [hosted workspace gate](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48230972498). Next independent pass is G2.

## Pass 4 — G2 real single-tool call

Run `deploy/gateway/demo.sh --evidence "$PWD/single-call.json"` on Linux with Cargo, curl and Python 3. The harness starts agentgateway v1.8.1, the tonic decision point, a one-tool HTTP server and a deterministic MCP agent. It provisions an independent AIP authority and signing keys at runtime. The gateway verifies the JWT issuer and audience and supplies the subject through CEL. At CheckResponse it recovers a per-call decision ID from request-phase processor metadata. The receipt store uses SQLite WAL with FULL synchronization.

The agent made two calls. One returned INVALID_AUTHORITY and zero upstream dispatches. One reached the server and returned its echo. Independent Ed25519 verification passed for both request receipts and the response. Hand check of the [retained output](evidence/g2/single-call.json) found decision `776dc560653ca71801bddf959ac9e3da` in the signed allow, the server’s forwarded header, and the signed response. The canonical params digest starts `f8cd3ec8`; the result digest starts `78ceafa3`. The server received an additional empty MCP _meta object after the request hook. The request receipt commits to the actual hook input.

`cargo fmt --all -- --check`, `cargo clippy --workspace --locked --all-targets --all-features -- -D warnings`, and `cargo test --locked -p aip-gateway -p aip-gateway-dp` run alongside the real-traffic script. The native workspace run is recorded against the published PR head. Next is G3.

## Pass 5 — G3 live authority checks

The G1 [workspace job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48230972498/job/148054395433) passed. Debug ran 304 binaries and 55 doctest targets, 3,467 passed, 0 failed, 10 ignored. Release ran the same targets, 3,469 passed, 0 failed, 8 ignored. G1 is DONE on its specified gates. The two pre-existing security checks remain tracked under G0. G2 implementation is `12424c29dd304984d7dd57bcbc4c62be6d2c7c42`.

The decision point requires a client certificate issued by its private gateway CA. Its per-call path verifies the expectation, root/delegation chain, typed tool action, server-scoped parameters, validity window and a fresh signed AIP revocation list. A SQLite high-water mark rejects old/conflicting snapshots and retains observed revoked JTIs. A missing or unreadable list blocks.

`deploy/gateway/demo.sh --evidence authorization.json` ran three real agent calls, four independently verified call receipts, eight negative gRPC cases and one missing-client-certificate check. The real agent was admitted once. A signed root revocation blocked its subsequent call. An identity header alone failed. [Public outputs](evidence/g3/authorization.json)

`cargo fmt --all -- --check` and `cargo clippy --workspace --locked --all-targets --all-features -- -D warnings` passed locally. The existing PR workspace and real-service jobs gate the published revision. Next is G4.

## Pass 6 — G4 passive inventory

G3 published at `27b6aab22cc1d261eda5427570521b5bdf1fb723`. The inventory consumes complete single-server `tools/list` responses on the authenticated hook. Ambiguous or incomplete listings invalidate the affected inventory. Checks use the last observed snapshot. A change that has never been listed is outside the sensor’s coverage. A changed pin stays blocked even if the old description reappears.

`cargo fmt --all -- --check` and `cargo clippy --workspace --locked --all-targets --all-features -- -D warnings` passed. `cargo test --locked -p aip-gateway -p aip-gateway-dp` ran 6 binaries and 2 doctest targets, 9 passed, 0 failed, 0 ignored. `deploy/gateway/demo.sh --evidence silent-change.json` exercised five agent calls, eight direct hook boundary cases and a client-certificate check. The tool changed from fingerprint `169528abfe697a8b8b5d384bbd61994c134314bad5a9ce3c9c98d0f8527c516d` to `e1167816b3dab9f1d1dc4224ab257f512f2b6e8268a217139f0391e787167ccd`. Its changed call was denied before upstream dispatch. Reapproval restored the call. All 15 stored receipts verified. [Traffic and signatures](evidence/g4/silent-change.json)

The hosted workspace gate follows on the published head. Next is G5.

## Pass 7 — G5 scanner approval

G4 published at `6a2fc87c5633a5bafe926b04b44ed1e9deb4a1cd`. The pinned scanner’s own YaraAnalyzer loads its packaged rules. A separate Linux process applies seccomp before importing the scanner. Four independent IPv4/IPv6 TCP/UDP socket probes each failed with EPERM. Scans use a private filesystem queue. The scanner receives tool definitions only. The approval signer checks the scanner revision and the exact submitted definition hash. The database attaches the signed verdict only if the same definition is still current.

`deploy/gateway/demo.sh --evidence yara-only.json` ran six agent calls. Two reached the tool and four were blocked. The initial clean tool had no rule hits. The poisoned description came from the add function’s docstring at the pinned upstream. The harness read it as inert text. It verified each approval signature and exercised the approved-clean option. [Outputs, isolation probes and rule IDs](evidence/g5/yara-only.json)

**G-D9, FIXED.** The first sidecar attempted to open a Unix-domain listener before sandboxing. This host rejected that socket. File-based bounded IPC removed the dependency and the real YARA run passed with the network filter active. [First run](evidence/g5/unix-socket-run.log.gz)

The release lock and upstream uv.lock select the build inputs. Connected setup is separate from the offline scanner runtime. Next is G6.

## Pass 8 — G6 policy lifecycle

G5 published at `0edba24f0f44cbefdfd8042dcc863ba20ec41ad2`. The offline `aip-gateway-policy` operator tool signs typed policies, simulates them against recorded identity, target and scan state, activates increasing versions and rolls back to a previously signed version. The service verifies the active policy under its independently configured public key. Both v2 receipt phases carry the policy digest and verdict. v1 receipts remain decodable.

`cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` passed. `cargo test --locked -p aip-gateway -p aip-gateway-dp` ran 7 binaries and 2 doctest targets, 9 passed, 0 failed, 0 ignored. `deploy/gateway/demo.sh --evidence policy-run.json` exercised eight agent calls, eight additional negative gRPC checks, three upstream dispatches and 19 verified call receipts. The v2 simulation predicted two policy changes over two historical calls. v1 stayed active until explicit activation. A real call received POLICY_DENIED under v2. Rollback to v1 restored the echo. [Signed policies and traffic](evidence/g6/policy-run.json.gz)

Next is G7. The Sniffer Dog ledger records D6 fixed in `4ec2373`.

## Pass 9 — G7 offline verification and live routes

G6 published at `47567de6ca5afa595e8c7308e0b8dc09de6307e1`. G2 passed its [hosted workspace gate](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48231841549/job/148057336571) with 306 binaries and 56 doctest targets. Debug had 3,467 passed, 0 failed, 10 ignored and release had 3,469 passed, 0 failed, 8 ignored. Its [real MCP integration](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48231841690) passed.

`deploy/gateway/demo.sh --bundle-dir ./local-bundle` used a separate upstream witness process, two authorized parameter sets and an isolated receipt database. A report with an extra appendix reproduced the run5 substitution at the MCP boundary. A separate agent connection also reached the loopback server directly. The verifier authenticated 17 request and 3 response receipts, found one payload digest mismatch, and rejected deletion from the signed gateway checkpoint. This host lacks tracefs. Its bypass verdict is CANNOT_PROVE. [Complete local bundle and collector diagnostic](evidence/g7/local-bundle.zip)

To verify offline, unpack the archive and run `aip-moat verify --gateway gateway-bundle.json --anchors-from anchors`. Hold the public anchors separately in an operational deployment. The route mandates gateway-only access to the specified upstream. A bypass finding requires an independently signed upstream call without the decision header and its TCP peer address/port matched to the completed Sniffer Dog transition of the expectation-bound process. The ordinary AIP reconciliation is reported alongside the route finding. An absent or unbound event supplies no positive attribution.

`cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` passed. `cargo test --locked -p aip-gateway -p aip-gateway-dp -p aip-moat --lib` ran three binaries, 38 passed, 0 failed, 0 ignored. The native job sets up tracefs and requires a positive peer/instance match; it retains failure evidence. D6 is fixed in the base. Next is G8.

## Pass 10 — G8 loopback benchmark

G7 published at `cfae38ab79806c134b362abb619003468fdce892`. Run `deploy/gateway/demo.sh --benchmark benchmark.json` on Linux with a fresh output path. The benchmark uses the pinned release gateway, a release decision point, the same verified JWT, agent, echo server and arguments in both cases. Eight initialized sessions issue an open-loop 100 calls/s. Two counterbalanced runs per configuration contribute 600 measured calls each. The schedule-to-reply measure includes late dispatches. Raw per-call times, each run, machine details and dispatch-to-reply percentiles are [retained here](evidence/g8/benchmark.json.gz).

| Loopback case | p50 ms | p99 ms | Completed calls/s |
| --- | ---: | ---: | ---: |
| Without hook | 1.499 | 4.007 | 100.21 |
| With hook | 2.551 | 7.709 | 100.23 |

On AMD EPYC 9V74 80-Core Processor (x86_64, 9 CPUs in affinity, kernel 6.18.64), the measured added p99 was 3.702 ms. The under-5-ms target was met on this run. Inside CheckRequest, authorization, signing and durable request persistence took p50 0.410 ms and p99 1.351 ms. The server witnessed 1,232 successful tool calls including warmups. The guarded half generated 616 request signatures and 616 response signatures. This measures loopback at one load point.

`cargo fmt --all -- --check` and `cargo clippy --workspace --locked --all-targets --all-features -- -D warnings` exited 0. `cargo test --locked -p aip-gateway -p aip-gateway-dp` ran 8 binaries and 2 doctest targets, 9 passed, 0 failed, 0 ignored. The full hosted workspace gate awaits the published commit. Next is G9.

| Prior pass, hosted quality job | Binaries / doctest targets | Debug passed / failed / ignored | Release passed / failed / ignored |
| --- | --- | --- | --- |
| G3 [quality](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48232424326/job/148059298032) | 314 / 57 | 3522 / 0 / 10 | 3524 / 0 / 8 |
| G4 [quality](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48232697093/job/148060206016) | 315 / 57 | 3524 / 0 / 10 | 3526 / 0 / 8 |
| G6 [quality](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48233635689/job/148063295811) | 316 / 57 | 3524 / 0 / 10 | 3526 / 0 / 8 |

The real-service workflow passed at each of those three revisions.

## Pass 11 — G9 console reader

G8 published at `8511b5d81696bfd1367b518ebc6a87941691a090`. The console patch on its separate specified base is [3ad67a7](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/commit/3ad67a78929b9a2a11a7c476f0a5fbd425bb2e31). The gateway PR pins that exact UI commit for the cross-branch integration. No merge or console deployment was made.

`npm run install:ci`, `npm run typecheck` and `npm run build` completed on the console branch. `VANIAN_CHROMIUM=/tmp/chromium deploy/gateway/demo.sh --console-test ../console/apps/vanian-console` drove real MCP traffic and all seven screens through an authenticated HTTPS reader and the built Worker. The locally installed browser was Chromium 158.0.8127.0. The API returned 16 decisions, 19 signed receipts, one MCP server with one tool and its scan results, one authorized identity, two signed policy versions and 13 blocked-call entries. UI tests opened the tool-scan view and rejected a nonmember. Contract tests checked four credential mismatches, four denied write verbs, paging, invalid sizes, scope, unknown routes and signature corruption. [Retained results](evidence/g9/https-browser.jsonl)

**G-D10, FIXED.** Two malformed cases and one oversized call legitimately had no canonical parameter digest. The first reader treated the missing digest as a byte array, returning 503 for valid signed receipts. It now renders an empty digest field and verifies the signature. The regression checks the real malformed-call receipts. [First run](evidence/g9/first-read.log.gz)

`cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` passed. `cargo test --locked -p aip-gateway -p aip-gateway-dp` ran 8 binaries, 2 doctest targets, 9 passed, 0 failed, 0 ignored. The hosted workspace and console jobs verify this published change. The reader limits each source projection to 50,000 rows and produces an explicit error when exceeded.

G5's [quality job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48233283105/job/148062136457) passed across 315 binaries and 57 doctest targets. Debug ran 3,524 passed / 0 failed / 10 ignored and release 3,526 / 0 / 8. The real MCP integration also passed. The remaining passes close native verification and outstanding G0 CI findings.

G9 implementation published at `c290f419271fe17dc773c9889d8ded455095006e`. The full existing console qualification also passed with its pinned Rust 1.99.1 and native source revision. Command: `AIP_CHECKOUT=/path/to/aip VANIAN_CHROMIUM=/tmp/chromium npm run verify:aip-console`. All 24 native/adapter and 16 existing Playwright tests passed, no skips and no retries. The original global JSONL ignore rule excluded the new browser result from the first commit. This evidence commit explicitly tracks it.

### G7 native result

On gateway head `cfae38ab79806c134b362abb619003468fdce892`, the [native job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48235059905/job/148067979038) captured and verified both cases. Its artifact has SHA-256 `85a36a622fbffc77fcc5a434384802e35d030f843d5d52b0e0365ab40c3a6bd3`. [Retained native seal](evidence/g7/native-bundle.zip)

```sh
unzip -q docs/gateway/evidence/g7/native-bundle.zip -d /tmp/vanian-native-g7
python3 -I integrations/moat/verify_seal.py /tmp/vanian-native-g7
target/debug/aip-moat verify --gateway /tmp/vanian-native-g7/gateway-bundle.json --anchors-from /tmp/vanian-native-g7/anchors
```

The independent offline replay matched all four seal entries with zero re-derived entries or failures. It verified 17 signed requests, 3 signed responses and zero unanswered allows. It reported one payload digest mismatch. A signed completed socket transition matched the independent upstream witness at `127.0.0.1:42466`; the configured gateway-only route returned UNAUTHORIZED_DIRECT_CALL. Ordinary AIP execution reconciliation separately returned CannotProve. These claims concern this single-host capture with process-separated authorities. The full workspace gate is recorded when its hosted run finishes.

## Pass 12 — G0 dependency and compatibility repairs

G9 was published at `c290f419271fe17dc773c9889d8ded455095006e`; its browser evidence is in `f0dface682d26c7b96f7f6e71f8ddd3544217f1f`. The native seal was preserved in `a5b1a3b2c40fcfa2bff0ac50c65075278fd1545e`.

**G-D8, FIXED.** The workspace now locks curve25519-dalek 5.1.0, ed25519-dalek 3.0.0, snow 0.10.3, serde_json 1.0.157 and rustix 1.1.6. The two service timestamp paths now use the existing time dependency, preserving whole-second UTC wire output. The workspace no longer includes chrono. Runtime Ed25519 key generation still uses OS randomness. The previously sealed native G7 signatures and both scenario findings verified with the new stack. [Offline replay](evidence/g0-security/previous-seal.json)

**G-D11, FIXED.** With G-D8 removed, the current workspace scan also identified RUSTSEC-2026-0459 in the bundled SQLite 0.35.0 bindings introduced by the gateway. The decision point now uses rusqlite 0.43.0 and bundled SQLite 3.54.1. The HTTPS reader checks its actual SQL runtime before opening a database and uses the pinned pysqlite3 wheel where necessary. The integration rechecked a corrupted receipt and the seven real pages. [First denied build](evidence/g0-security/before-sqlite-fix.log.gz)

- `cargo audit --ignore RUSTSEC-2026-0097 --json` (cargo-audit 0.23.0): 372 dependencies, 1,629 advisories, 0 vulnerabilities and 0 warnings. The repository's pre-existing ignore remained in the command. The separate fuzz lock returned 98 dependencies, 0 vulnerabilities and 0 warnings. [Workspace](evidence/g0-security/cargo-audit.json) · [Fuzz lock](evidence/g0-security/fuzz-audit.json)
- `cargo deny check` (cargo-deny 0.22.3): advisories, bans, licenses and sources all passed under the existing repository configuration. [Output](evidence/g0-security/cargo-deny.log.gz)
- `cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` passed. `cargo test --locked -p aip-crypto -p aip-transport -p aip-gateway -p aip-gateway-dp -p airon-aip`: 27 binaries and 5 doctest targets, 208 passed, 0 failed, 3 ignored. The regression checks the timestamp at a non-UTC offset with fractional seconds.
- From `aip-standalone/aip-gateway`, `ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run receipt_decoder "$CROOT" -- -seed=1 -runs=10000 -max_len=262145` completed 10,000 runs with the updated fuzz lock. `VANIAN_CHROMIUM=/tmp/chromium deploy/gateway/demo.sh --console-test ../console/apps/vanian-console` passed the eight HTTPS projections and rendered every requested screen.
- G7 and G8 each passed the workspace and real-service gates. Each hosted workspace run executed 317 binaries and 57 doctest targets. Debug recorded 3,524 passed / 0 failed / 10 ignored and release 3,526 / 0 / 8. [G7 workspace](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48235060059/job/148067979365) · [G8 workspace](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48235520227/job/148069505613)

**G-D7 remains OPEN.** Running Helm 3.18.6 against the current chart with the exact arguments from the `template-enabled` case in `validation/enterprise/results/HELM_20261028T103133Z/report.json` reproduced the archived YAML byte-for-byte (SHA-256 `e5efc92b55a62f799174498ff0ef11003d3ea18487b71e1f0e5b005bef8ba5ed`). The four HIGH findings also describe this intentionally host-scoped Sniffer Dog probe when enabled. The native example explains its required access in `deploy/enterprise/kubernetes/README.md`. The archived result and Trivy gate remain intact. The security gate stays blocked pending a deployment disposition.

## Pass 13 — G8 remeasurement on the repaired dependency graph

The tested security-repair head was `05291a1d67af16c4ae28be141cb4a89b4f379e96`. Each of three fresh stack starts executed `deploy/gateway/demo.sh --benchmark trial-N.json` on the same shared AMD EPYC host and release profile as pass 10. Each trial accepted 600 measured calls per configuration at a scheduled 100/s, plus 16 warmups per configuration. Each witnessed all 1,232 tool calls and stored 616 signed request/response pairs. The second guarded run completed below the offered rate. Negative differences between independent noisy tails do not establish a speedup.

| Trial / raw samples | Without hook p50 / p99 ms | With hook p50 / p99 ms | Added p99 ms | Calls/s without / with |
| --- | ---: | ---: | ---: | ---: |
| [1](evidence/g8/security-trial-1.json.gz) | 1.667 / 51.449 | 3.137 / 9.532 | -41.917 | 100.28 / 100.24 |
| [2](evidence/g8/security-trial-2.json.gz) | 1.682 / 8.181 | 3.236 / 121.569 | 113.387 | 100.28 / 91.96 |
| [3](evidence/g8/security-trial-3.json.gz) | 1.482 / 19.813 | 2.932 / 27.115 | 7.302 | 100.29 / 100.22 |

Pooling the raw schedule-to-reply samples gives p50 1.599 / 3.098 ms and p99 20.929 / 80.403 ms without / with the hook. The added p99 is **59.474 ms**. The 5 ms target was missed on the pooled run and on two of three individual trials. G8 requires the measurement even when the target is missed. The separate native-host job uses the same script and publishes raw timings. Recompute the pooled percentiles from this checkout:

```sh
python3 - <<'PYBENCH'
import gzip, json, math, pathlib
runs = [json.load(gzip.open(p)) for p in sorted(pathlib.Path("docs/gateway/evidence/g8").glob("security-trial-*.json.gz"))]
for mode in ("without_hook", "with_hook"):
    times = sorted(row[4] / 1e6 for trial in runs for run in trial[mode]["runs"] for row in run["samples_ns"])
    print(mode, len(times), [times[math.ceil(q * len(times)) - 1] for q in (.50, .99)])
PYBENCH
```

## Hosted qualification and final evidence

The final executable dependency graph is from `05291a1d67af16c4ae28be141cb4a89b4f379e96`. Benchmark workflow and retained local trials were published at `9300ab593d3283c629b7faa1b1714f0641b34983`. This closing evidence update changes no executable source.

| Pass | Checks and retained results |
| --- | --- |
| G0 supply chain | On the repaired graph, the [hosted dependency checks](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48238167325/job/148078334099) and [secret scan](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48238167409/job/148078334466) passed. A separate `cargo audit --json` with an empty ignore list returned zero vulnerabilities and zero warnings. [Output](evidence/g0-security/audit-without-exceptions.json). The [Trivy gate](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48238167409/job/148078334509) remains red on the host-scoped probe. |
| G7 repeat on repaired graph | The [native capture](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48238167561) reproduced 17 request signatures, 3 response signatures, 1 digest mismatch, zero unanswered allows, and the direct connection at `127.0.0.1:45464`. Offline replay verified all four seal entries, with zero missing or re-derived. Archive SHA-256 `0c5de1d2c47a26708be5c321fb8b5ada72764a9db752e545867b7301206dc24d`. [Native repeat](evidence/g7/native-after-dependency-repair.zip) |
| G8 independent Linux run | `deploy/gateway/demo.sh --benchmark "$RUNNER_TEMP/benchmark.json"` on Intel Xeon 6975P-C, four assigned CPUs, kernel 7.0.0-1018-aws. The [hosted benchmark](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48238545229/job/148079600380) measured 600 calls per configuration plus 16 warmups. Without the hook: p50 1.071 ms, p99 1.358 ms, 100.30 calls/s. With it: p50 2.478 ms, p99 3.551 ms, 100.25 calls/s. Added p99 **2.193 ms**. CheckRequest inside the decision process measured p50 0.535 ms, p99 0.768 ms. The 5 ms target was met on this host and missed in the pooled shared-host trials above. [Raw run](evidence/g8/native-benchmark.zip) |
| G9 | The [workspace gate](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48236677105/job/148073373780) executed 317 binaries and 57 doctest targets in each profile. Debug 3,524 passed / 0 failed / 10 ignored. Release 3,526 / 0 / 8. The [real seven-screen hosted test](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48238545229/job/148079600347) also passed on the repaired graph. |

**Next task:** resolve G-D7 with the accountable deployment owner. Removing the host privileges would change the qualified sensor boundary. No exception has been recorded. The draft PR is unmerged.

### Source branch and PR-merge qualification

The GitHub test merge at `ceff12544857a89d1eae82482465234acd99c31f` combines gateway ledger head `bb3ddbc38ee5414522310ac1eba35b53be5ec700` with the advancing Sniffer Dog base `d3dd3861a67b6fe9c235c3eb99e5818c4fe00bed`. The PR merge adds seven test binaries and one doctest target relative to the published source branch. The counts labeled hosted workspace above describe GitHub's tested PR merge for the named runs. The native gateway job now also runs formatting, Clippy and the complete debug workspace after checking out and asserting the precise PR head. It retains the full Cargo log as `gateway-source-workspace`.

On the source branch after the dependency repair, `cargo test --workspace --locked --no-fail-fast` completed 310 test binaries and 56 doctest targets locally: 3,469 passed / 1 failed / 10 ignored. All 15 SoftHSM2 tests passed with the pass-2 real Debian module and PATH wrapper. The remaining failure was the already recorded G-D4: this runner denied BPF load with EPERM before the kernel verifier evaluated the test. The local run used `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`. [Complete source-branch output](evidence/g0-security/source-workspace-local.log.gz)

The evidence commits `9300ab5` and `bb3ddbc` preserved the executable source tested above. The following native run checks the published head under its own commit identifier and the PR workspace gate continues to check the merge. Reproduce on native Linux using the commands in `.github/workflows/vanian-gateway.yml`.


## Final exact-source qualification

Gateway implementation and qualification workflow: `29137cefd7b952be2da5f52033f7ab265bb3e151`. Console: `3ad67a78929b9a2a11a7c476f0a5fbd425bb2e31`. The final ledger and artifact commit can be identified with `git log -1 --format=%H -- docs/gateway/evidence/qualified-source`.

| Tested checkout | Commands | Test binaries / doctest targets | Passed / failed / ignored |
| --- | --- | ---: | ---: |
| Exact gateway head, native Linux | `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`, `bash validation/ci/with_cgroup.sh cargo test --workspace --locked --no-fail-fast` | 310 / 56 | 3470 / 0 / 10 |
| PR test merge, debug | Same formatting, Clippy and debug workspace gate | 317 / 57 | 3525 / 0 / 10 |
| PR test merge, release | `bash validation/ci/with_cgroup.sh cargo test --workspace --release --locked --no-fail-fast` | 317 / 57 | 3527 / 0 / 8 |

The native runner exercised the BPF assertion that failed on the constrained local host. [Exact-head job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122/job/148083628118) · [Full exact-head log](evidence/qualified-source/workspace.zip) · [PR merge job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758105/job/148083627867)

The [real MCP and console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) passed. All seven screens displayed gateway data. The contract checked 16 decisions, 19 receipts, one server, one tool, one agent, one inventory entry, two policy versions and 13 blocked-call alerts. The reader rejected signature corruption.

After verifying the downloaded native archive digest, `python3 -I integrations/moat/verify_seal.py <unpacked-directory>` verified all 4 entries. `aip-moat verify --gateway <unpacked-directory>/gateway-bundle.json --anchors-from <unpacked-directory>/anchors` authenticated 17 requests and 3 responses, with 0 unanswered allows, 1 payload digest mismatch and 1 independently matched unauthorized direct connection (peer `127.0.0.1:36408`). Ordinary AIP reconciliation returned CannotProve. [Offline-verifiable native bundle](evidence/qualified-source/native.zip)

| Final native benchmark at 100 calls/s | Scheduled-to-reply p50 | Scheduled-to-reply p99 | Completed calls/s |
| --- | ---: | ---: | ---: |
| Without hook | 0.980 ms | 1.320 ms | 100.30 |
| With hook | 2.342 ms | 3.350 ms | 100.26 |

On the four-CPU Intel Xeon 6975P-C runner, `deploy/gateway/demo.sh --benchmark "$RUNNER_TEMP/benchmark.json"` measured 600 calls per configuration plus warmup. Added p99 was **2.030 ms**. In-process CheckRequest p50/p99 was **0.495 / 0.786 ms**. The pooled three-trial shared-host measurement in pass 13 missed the target at **59.474 ms added p99**. [Native raw samples](evidence/qualified-source/benchmark.zip)

The retained source-workspace, native and benchmark ZIP digests respectively were `5f06e5543446aafdef105837dabbae9b0e38d0441dcb8a23e68ef3ca51d37ad4`, `414ca667e438f17196308f79976f6ad8d252805570eb774bc9668f5779e7c1b0` and `9ea48afcef774616629274aec9ce648373a18f63032d66c05b72ae6119751683`. Each matched its GitHub artifact before analysis.

The final SARIF still contains exactly four HIGH findings on the historical enabled probe render: KSV-0009, KSV-0010, KSV-0118 and KSV-0121. Its SHA-256 matches the current chart's enabled render as recorded in pass 12. Dependency audit and secret scanning passed. G-D7 remains open and G0 remains BLOCKED. G1 through G9 are DONE. No new defect was observed in this qualification. [Final Security workflow](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758117)

## G0 follow-up — explicit probe seccomp and measured host access

**G0 BLOCKED, G-D7 OPEN.** Commit `70a733e66d517ee6c682c3ffae60460b06d70fa8` ports the pod-level RuntimeDefault setting and focused packaging regression from [PR #17](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/17). On the earlier gateway head the new assertion failed once. The chart now sets the profile on the probe pod. The node runtime still determines which syscalls it permits. Commit `0212eccc4646f2240888d3b3be17bfcdff07d377` adds the comparison and the CI step. The evidence commit is available with `git log -1 --format=%H -- docs/gateway/evidence/probe-seccomp`.

| Helm 3.18.6 manifest checked with Trivy 0.77.0 | Resources | HIGH / CRITICAL | Exit | HIGH rules |
| --- | ---: | ---: | ---: | --- |
| Archived October probe + collector | 4 | 4 / 0 | 1 | KSV-0009, KSV-0010, KSV-0118, KSV-0121 |
| Fresh enabled probe + collector | 4 | 3 / 0 | 1 | KSV-0009, KSV-0010, KSV-0121 |
| Fresh collector only | 3 | 0 / 0 | 0 | None |

Run `bash validation/enterprise/scan_probe_profiles.sh /tmp/vanian-probe-scan-01` from the checkout with these CLIs on PATH and a new output directory. Overall exit was 1. All three scans used secret and misconfiguration checks with the embedded release policy and an isolated cache. The original archive SHA-256 is `e5efc92b55a62f799174498ff0ef11003d3ea18487b71e1f0e5b005bef8ba5ed`. The fresh enabled render SHA-256 is `7cf78791b70c2fa85b8f1d977264ea8bcf684829ac657ee12f6ccf94c60f35b0`. The fresh collector-only render contains one Deployment, its Service and its PVC. The collector-only result measures that manifest's configuration. Separate host sensing and evidence delivery need deployment qualification.

The whole-checkout scan used `git archive 0212eccc4646f2240888d3b3be17bfcdff07d377` (tree `5427a9dfc1df0af8514e4d9e545f5f674f928603`), extracted to an empty directory, and `trivy fs --cache-dir "$FRESH_CACHE" --offline-scan --skip-check-update --scanners secret,misconfig --severity CRITICAL,HIGH --exit-code 1 --format sarif --output "$REPORT" .`. It found all four historical HIGH rules, zero CRITICAL and zero secret findings. The existing repository-wide CI check continues to run. Its new follow-up step scans actual rendered Kubernetes manifests even when that original scan fails. [Scanned manifests, raw SARIF, logs and regression output](evidence/probe-seccomp/trivy-reports.zip)

The three active findings are host networking, the host PID namespace and hostPath volumes. The probe has read-only mounts for tracefs, procfs and cgroups and a separate writable hostPath for its transport state. The Kubernetes template is opt-in. In a negative startup control, the real `aip-probe` binary was configured with the chart's `sched,cgroup,sockstate,connector` set on a local runner with zero effective capabilities and no tracefs mount. It exited 1 at sched initialization. Coverage from a Kubernetes node with RuntimeDefault remains unverified. [Probe code](../../../aip-standalone/aip-probe/src/main.rs) · [Chart qualification notes](../../../deploy/enterprise/kubernetes/README.md)

| Command | Local result |
| --- | --- |
| `python3 -B validation/enterprise/test_packaging.py` | 16 passed, 0 failed. |
| `cargo build --locked --release -p aip-probe -p aip-collector -p aip-observe-verify`, then `python3 -B validation/enterprise/test_deb.py` | 13 passed, 0 failed. Initial discovery before building the required release executables stopped during setup with 0 tests. |
| `cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` | Both exited 0. |
| `cargo test --locked -p aip-gateway -p aip-gateway-dp` | 8 test binaries, 2 doctest targets, 9 passed, 0 failed, 0 ignored. |
| `deploy/gateway/demo.sh --evidence "$OUT/gd7-single-call.json"` | 8 agent calls, 5 blocked, 3 reached the tool. Including the 8 direct boundary checks, [16 signed request and 3 signed response receipts](evidence/probe-seccomp/single-call.json.gz). |
| `cargo test --workspace --locked --no-fail-fast` | 310 test binaries, 56 doctest targets, 3,469 passed, 1 failed, 10 ignored, exit 101. This local host denied BPF loading in the existing G-D4 kernel verifier case. [Full output](evidence/probe-seccomp/local-workspace.log.gz) |

No new defect was observed. The next G0 decision is the target deployment for host observation and the owner’s disposition of the immutable historical findings. No finding has an exception. G1–G9 remain DONE.

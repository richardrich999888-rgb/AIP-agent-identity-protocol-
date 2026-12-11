# VANIAN integration loop

Backend branch `claude/vanian-integration`, created from `origin/claude/vanian-gateway` at `fbad0603ca07`. Console branch `claude/console-integration-live`, created from `origin/claude/console-gateway-live` at `3ad67a78929b`. One task per pass: the first IN_PROGRESS task, else the first TODO. Statuses: TODO, IN_PROGRESS, DONE, BLOCKED.

Standing constraints inherited from the gateway loop: G0 is BLOCKED on G-D7 (four Trivy HIGH findings on the host-scoped Sniffer Dog probe render), an owner decision. The probe privileges and the Trivy gate are not changed here. Sniffer Dog S2, S4, S5 and S6 are out of scope.

## Tasks

| Task | Status | Evidence |
| --- | --- | --- |
| I0 Pin and notices | BLOCKED | [Latest licence and checkout qualification](evidence/i0/recheck/README.md). G-D7 remains open on the enabled host probe and its archived render. |
| I1 vanian-guard skeleton | TODO | |
| I2 Data Protection | TODO | |
| I3 Indian-language path and Guardrails | TODO | |
| I4 Runtime Protection | TODO | |
| I5 Intent Classification | TODO | |
| I6 Detection content and alert rules | TODO | |
| I7 Investigations | TODO | |
| I8 Conversations and behaviour | TODO | |
| I9 AI FinOps | TODO | |
| I10 Model Protection | TODO | |
| I11 AI Red Teaming | TODO | |
| I12 Identity and administration | TODO | |
| I13 Compliance and AI Governance | TODO | |
| I14 Discovery | TODO | |
| I15 Approval, credentials, sandbox | TODO | |
| I16 Scanning, A2A, deception, memory | TODO | |
| I17 Computed and admin screens | IN_PROGRESS | [Six gateway views](evidence/gateway-reports/README.md). ROI, Ghost & Orphan AI and Deployments remain in Demo. |
| I18 Final qualification | TODO | |

## Screen ledger

A screen is LIVE only when an end-to-end Playwright test drives real traffic or real input through the backend to that screen, on the built Worker, with the reader's tenant checks on. Seven LIVE views use signed archives and thirteen use the authenticated gateway. An operator needs both sources for all twenty views. The gateway views are read-only and reflect the records in the selected time window.

[Previous control qualification](evidence/console-controls/README.md) · [Six additional gateway screens](evidence/gateway-reports/README.md)

| Screen | Status | Backing module | Evidence |
| --- | --- | --- | --- |
| Home (`home`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Security Posture (`security-posture`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| AI Applications (`ai-applications`) | DEMO | I14 | |
| App Catalog (`app-catalog`) | DEMO | I14 | |
| AI Agents (`ai-agents`) | LIVE | gateway reader `agents` | [I0 built Worker and gateway](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483/job/148415975023) |
| Shadow AI (`shadow-ai`) | DEMO | I14 | |
| MCP Servers (`mcp-servers`) | LIVE | gateway reader `servers`, `tools` | [I0 built Worker and gateway](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483/job/148415975023) |
| Behavioral Activity (`behavioral-activity`) | DEMO | I8 | |
| Data Protection, analytics view (`data-analytics`) | DEMO | I2 | |
| Risk Analysis (`risk-analysis`) | LIVE | gateway reader `risk-analysis` | [Gateway reports](evidence/gateway-reports/README.md) |
| AI Adoption (`ai-adoption`) | LIVE | gateway reader `ai-adoption` | [Gateway reports](evidence/gateway-reports/README.md) |
| ROI (`roi`) | DEMO | I17 | |
| Analytics (`analytics`) | LIVE | gateway reader `analytics` | [Gateway reports](evidence/gateway-reports/README.md) |
| Conversation Explorer (`conversations`) | DEMO | I8; intent column I5 | |
| Intent Classification (`intent-classification`) | DEMO | I5 | |
| Alerts (`alerts`) | LIVE | gateway reader `alerts` (entries only, rules I6) | [I0 built Worker and gateway](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483/job/148415975023) |
| Investigations (`investigations`) | DEMO | I7 | |
| Runtime Protection (`runtime-protection`) | DEMO | I4 | |
| Guardrails (`guardrails`) | DEMO | I3 | |
| Model Protection (`model-protection`) | DEMO | I10 | |
| Data Protection (`data-protection`) | DEMO | I2 | |
| AI Red Teaming (`ai-red-teaming`) | DEMO | I11 | |
| Policies (`policies`) | LIVE | gateway reader `policies` | [I0 built Worker and gateway](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483/job/148415975023) |
| Users (`users-groups`) | DEMO | I12 | |
| Groups (`groups`) | DEMO | I12 | |
| Compliance (`compliance`) | DEMO | I13 | |
| AI Governance (`ai-governance`) | DEMO | I13 | |
| Sniffer Dog (`sniffer-dog`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| AIP Identity (`identity-authorization`) | LIVE | gateway reader `decisions` | [I0 built Worker and gateway](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483/job/148415975023) |
| Agent Lineage (`agent-lineage`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Ghost & Orphan AI (`ghost-orphan-agents`) | DEMO | I17 | |
| Attribution (`attribution`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Agent Inventory (`agent-inventory`) | LIVE | gateway reader `inventory` | [I0 built Worker and gateway](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483/job/148415975023) |
| Runtime Activity (`runtime-activity`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Execution Evidence (`evidence-audit`) | LIVE | gateway reader `receipts` | [I0 built Worker and gateway](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483/job/148415975023) |
| Verification (`verification`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Audit Trails (`audit-trails`) | LIVE | gateway reader `audit-trails` | [Gateway reports](evidence/gateway-reports/README.md) |
| Spending (`ai-finops`) | DEMO | I9 | |
| Token Usage (`token-usage`) | DEMO | I9 | |
| Cost Optimization (`cost-optimization`) | DEMO | I9 | |
| Integrations (`integrations`) | LIVE | gateway reader `integrations` | [Gateway reports](evidence/gateway-reports/README.md) |
| Deployments (`deployments`) | DEMO | I17 | |
| SSO & SCIM (`sso`) | DEMO | I12 | |
| Roles & Permissions (`rbac`) | DEMO | I12 | |
| Billing (`billing`) | DEMO | I12 | |
| Settings (`settings`) | LIVE | gateway reader `settings` | [Gateway reports](evidence/gateway-reports/README.md) |
| Detection Content | NEW | I6 | |
| Human Approval | NEW | I15 | |
| Credential Brokering | NEW | I15 | |
| Agent Sandboxing | NEW | I15 | |
| Config Scanning | NEW | I16 | |
| A2A Governance | NEW | I16 | |
| Deception | NEW | I16 | |
| Memory Protection | NEW | I16 | |

Totals across 54 screens — 20 LIVE, 26 DEMO, 8 NEW, 0 BLOCKED.

## Pass log

### Pass 1: I0

Commits: `a45e189` (pins, licence verifier, SBOM generator, tests, IndicLID statement), `4eafecd` (notices, SBOM), `6d68e7c` (upstream notes), `52392d3` (this file).

| Check | Result |
| --- | --- |
| `bash deploy/integration/clone_upstreams.sh /home/user/upstream` | exit 0, 70/70 repos, 2m54s, 5.0 GB |
| `python3 -I deploy/integration/verify_pins.py /home/user/upstream` | pins=70 verified=70 problems=0 ([output](evidence/i0/verify_pins.txt)) |
| CycloneDX 1.6 schema validation of [the SBOM](evidence/i0/upstreams.cdx.json) | 0 errors; a negative control gave 1 error; two generations are byte-identical |
| `ruff check`, `mypy --strict`, `pytest` on `deploy/integration/` | clean, clean, 57 passed |
| `cargo fmt --all -- --check`; `cargo clippy ... -D warnings` | exit 0; exit 0 |
| `cargo test --workspace --locked --no-fail-fast` (local, rustc 1.97.0) | 310 binaries, 3,470 passed, 0 failed, 10 ignored |
| `bash validation/ci/with_cgroup.sh cargo test ...` | not runnable here (no systemd or cgroup v2, exit 1); hosted CI result pending |
| `cargo audit`, `cargo deny`, `pip-audit`, `npm audit`, Trivy | I0 adds no dependency or image; tools not installed here; hosted audit pending |

All local output is in [local-gate.txt](evidence/i0/local-gate.txt).

Licence mix of the 70 pins:
- Apache-2.0: 44
- MIT: 24
- LGPL-3.0-only: 1 (dfir-iris, separate service only)
- BSD-3-Clause: 1 (zeek)

Defects: none numbered. Before committing, `sbom.py` overwrote the lock file when the lock was passed as the output path. The lock was regenerated byte-identical, and a guard plus a regression test were added (`test_sbom_refuses_to_overwrite_its_input_lock`).

Owner decisions recorded in [UPSTREAM_NOTES](UPSTREAM_NOTES.md), none needed yet:
- IndicTrans2 models are gated on Hugging Face (I3).
- `nvidia/gliner-PII` has licence `other` (I2).
- LlamaFirewall CodeShield is outside `LlamaFirewall/` and uses semgrep, which is LGPL-2.1 (I4).

`origin/claude/vanian-gateway` moved past `fbad0603` with three probe and Trivy-scope commits (`70a733e`, `0212ecc`, `9d0d169`). They are not merged here.

Ledger: LIVE 14, DEMO 32, NEW 8, BLOCKED 0.


### I0 checkout and audit qualification

9 December 2026. The backend changes are `5bb034c` (restrict the PurpleLlama checkout), `261ed32` (run the exact backend revision with the pinned console on Linux), and `b245ca6` (enforce the other three mixed-licence scopes). Console commits are `d0c1296` (remediate six production packages), `5992ce7` (backport the gateway's audited Rust dependencies) and `971fb77` (replace the two yanked dependency versions and their generated Serde crates). Both PRs are draft. [Backend #35](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/35) · [Console #36](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/36)

| Check | Observed result |
| --- | --- |
| Pinned licence verification and CycloneDX reproduction | 70 verified, 0 problems. The 70-component SBOM matched the committed file byte for byte. Four upstreams had freshly materialized, path-restricted checkouts. The remaining 66 used their pinned Git trees and licence evidence for this verification. |
| Restricted working trees and stored Git blobs | PurpleLlama 96 files / 96 blobs, Indpy 6 / 6, agent-threat-rules 848 / 848, agent-governance-toolkit 4,981 / 4,824. Every stored blob was in the approved set. Fresh checkout and reuse both passed on the hosted runner. |
| Python pin tooling | Ruff passed, strict mypy passed for six source files, pytest 65 passed with zero failed or skipped, pip-audit found zero vulnerabilities in 11 test-environment packages. |
| Native Linux backend | Rustfmt and all-features Clippy passed. The cgroup workspace run passed 3,470 tests with 0 failed and 10 ignored across 310 binaries and 56 doctest targets. |
| Console | Production npm audit reported zero. Typecheck and build passed. Hosted qualification passed 24 native/adapter tests and 16 Playwright tests with zero skips. Local browser-only qualification passed 15 and skipped one native fixture. |
| Reader regression | Eight real MCP calls through the built Worker test stack. Five blocked, three reached the tool. Seven screens displayed verified rows. Per-screen counts and the signed receipt are in the retained gateway log. |
| Rust supply chain | Standalone cargo-audit found zero vulnerabilities or warnings on both branches with an empty ignore list. Cargo-deny passed the repository policy on both. On console CI, 289 binaries and 54 doctest targets ran in each profile. Debug passed 3,340 with 10 ignored and release passed 3,342 with 8 ignored. Both had zero failures. The focused run passed 200 across 19 binaries and 3 doctest targets, with 3 ignored. |
| Trivy | I0 introduced zero images. Repository scans reproduced G-D7 on both PRs. The archived enabled profile had four findings, the backend PR's current enabled render had three, and both collector-only renders had zero. The console PR's enabled render had four. |

**Disposition.** The outstanding repository-wide security check keeps I0 BLOCKED under the all-gates rule. The G-D7 deployment disposition belongs to the owner. I1 remains TODO. Screen totals are 14 LIVE, 32 DEMO, 8 NEW and 0 BLOCKED.

| Defect | Reproduction and resolution |
| --- | --- |
| I-D1 | An unrestricted clone wrote two forbidden synthetic marker files. An initial sparse checkout still stored an extra root blob in the real PurpleLlama repository. The checkout now verifies both the working tree and the object store and refuses unsuitable existing clones. Three other mixed-licence pins use the same check. |
| I-D2 | `npm audit --omit=dev` found six affected production packages on the console base, one critical, three high and two moderate. The upgraded lockfile reports zero at every severity. |
| I-D3 | pip-audit reported PYSEC-2026-1845 for pytest 8.4.2 in the original pin-test environment. The pinned pytest 9.0.3 environment passed the audit. |
| I-D4 | Standalone cargo-audit found five RustSec advisories in the console base lockfile. The first dependency update resolved the five and surfaced four yanked packages. The final console lockfile gives zero advisories and zero warnings. |

[Exact commands and retained raw outputs](evidence/i0/QUALIFICATION.md) · [Native and paired qualification](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690483) · [Console qualification](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48333492254) · [Backend security scan](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48335690462) · [Console security scan](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48333492178)

### I0 licence and Git LFS recheck, 10–11 December 2026 (IST)

I0 remains **BLOCKED** on G-D7. I1 remains TODO. The code revisions are `b5b00ec82f72` and `1a7466b143fc` on [backend draft PR #35](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/35). Qualification paired this backend with `971fb77cdcb6` on [console draft PR #36](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/36).

| Defect | Observation and correction |
| --- | --- |
| I-D5 | The source inventory omitted Probo's two CC-BY-SA-4.0 data notices and OpenMeter's bundled Benthos MIT notice. The lock and verifier now check their hashes at the upstream pins. The SBOM attributes the three components individually. The retained recheck matched 73 licence records across 70 repositories. |
| I-D6 | A Git LFS-enabled checkout downloaded a synthetic object before model review and materialized a file from the unpinned default branch. Fresh checkouts skip LFS downloads and check out the pin directly. Reuse checks refuse hydrated LFS files and cached objects without deleting them. The regression passed all seven subtests. |

Rustfmt and Clippy passed. The cgroup run passed 3,470 tests with zero failures and 10 ignored across 310 binaries and 56 doctest targets. Ruff and strict mypy passed. Pytest passed 68 tests and seven subtests. Independent Rust audits of both lockfiles, pip-audit and the production npm audit reported zero vulnerabilities. The paired console passed 24 native and adapter tests and 16 Playwright tests.

The built Worker showed verified rows on seven gateway screens after eight MCP calls. Five calls were blocked and three reached the tool. The remaining seven LIVE screens retain their earlier archive-reader qualification. Screen ledger totals are **14 LIVE / 32 DEMO / 8 NEW / 0 BLOCKED**.

[Commands, outputs and source inventory](evidence/i0/recheck/README.md) · [Native and paired qualification](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48618143616) · [Security check](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48618143581)

### Console controls, 11 December 2026 (IST)

Console revision `856b566c7b233fc72259550ca0a82b7a8d6aded8` addresses I-D7 through I-D11. The fixes cover reader failures and redaction, stale selections and retries, navigation and module controls, keyboard graph inspection, and scoped exports. The built Worker passed 87 Playwright tests, and 30 native and adapter tests passed with zero skips. On two emulated touch viewports, all 16 checks passed. The paired gateway run used backend `af22332e934d6dfd4a2a40bf5c1cc771e81681f3`. Eight MCP calls produced five blocks and three tool calls. Seven gateway screens exercised 35 record controls, and seven archive screens exercised real native records with tenant checks. [Defects, commands and raw evidence](evidence/console-controls/README.md)

I0 remains **BLOCKED** on G-D7. I1 remains TODO. Screen ledger totals are **14 LIVE / 32 DEMO / 8 NEW / 0 BLOCKED**.

### Additional live console buttons, 11 December 2026 (IST)

I17 is **IN_PROGRESS**. Six computed and administrative views use authenticated gateway records. The built Worker passed 88 Playwright tests with no retries or skips and 32 native and adapter checks. The paired run verified 78 record actions and 26 denied requests on 13 gateway screens. Seven archive screens also passed using signed process observations. Totals are **20 LIVE / 26 DEMO / 8 NEW / 0 BLOCKED**. Each view has the scope described in the [report and source records](evidence/gateway-reports/README.md).

The reader now uses cryptography 50.0.0 for qualification (8fc2835). The gateway projections and their HTTPS regressions are at 78a1279. Console 540e6a0 includes the six screens, chart filters and related-record links. The report records I-D12 through I-D14, reproduction commands and failing runs. I0 remains **BLOCKED** on G-D7. I1 remains TODO. ROI requires measured cost and outcome inputs. Ghost & Orphan AI requires reconciled inventory and independent bindings. Deployments requires an air-gapped install verified on a fresh cluster.

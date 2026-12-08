# End-to-end validation record

Status: **MERGED SOURCE NOT YET EXECUTED.** `fix/vanian-final-e2e-recovery`
joins two independently validated lines: the PR #12 recovery line (which
carries PR #11) and 32 later PR #8 commits. Each line's recorded results below
apply to **its own recorded source only**. No pass on either line is evidence
for the merged source until the merged source itself runs; see
[MERGED_ACCEPTANCE.md](../../validation/final_acceptance/MERGED_ACCEPTANCE.md)
for what has and has not been executed at the merge.

## 2026-11-02 update — runtime source `3e6c179`

**Assignment status: PARTIAL; engineering validation, with acceptance gates still open.**
This dated section is the current snapshot at
`3e6c1794000fa23006ef623722e37700e49582b7`. The historical text after the divider
is preserved unchanged; its references to “current” describe its own recorded
source and date. Keep PRs #6, #7 and #8 in draft until the remaining criteria
are satisfied.

### Latest executed results and separate acceptance status

| Source / scope | Actual result | Separate evidence or acceptance limit |
| --- | --- | --- |
| `1968d45`, core run `41297713153` | Positive, genuine observer interruption and fresh recovery PASS; all three original bundles independently verified | Retained baseline, not a substitute for the new governance source |
| `3e6c179`, governance run `41432473155` | Linux missing-assets refusal, positive workload, observer interruption, fresh recovery and all enterprise clients PASS | **Independent offline replay of all three new originals: PASS** |
| `3e6c179`, actual OPA/OTel components | Mac and Linux strict 21/21 PASS, no skips | Component fixtures and local transport checks; no new agent-task proof |
| `0b34730`, Agent Zero invoice run `41299438636` | Genuine business task executed after capability; eight successful HTTP200 framework-period model requests; exit 1/business FAIL | 198 original signed batches pass integrity and all-six-sensor task coverage; required bound FileEvent and business report missing |
| `0b34730`, Agent Zero Click run `41299441797` | Separate capability FAIL; selected GitHub task NOT_STARTED | No accepted patch or independent task regression review |
| `0b5b367`, DeerFlow `41303013832` / OpenHands `41303022348` | Both separate native capability stages FAIL; business NOT_STARTED | DeerFlow: one HTTP200, zero native tool calls/results; OpenHands: one HTTP400, zero HTTP200, exact rejection reason unknown |

The new governance artifact is `13136100222`, original ZIP size 1,192,822 bytes,
GitHub service SHA256
`48ccc9525cade552b8eb28874e0c786b96a4b00024defd8b17e7cd9fbab6a505`.
[Run 41432473155](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/41432473155)
reports successful execution. The complete original ZIP is locally SHA-256 and
CRC verified, with all 154 original members unchanged. [Independent replay](../../validation/enterprise/results/GOVERNANCE_20261102/genuine-3e6c179/preservation-index.json)
passes all three actual bundles, the OPA decision/hash links and final Collector
nonce/trace/parent/timestamp checks. Positive/recovery have independently checked
all-six task coverage; interruption correctly has none. These are new original
records, separate from the older 1968 baseline. The retained
[1968 baseline](../../validation/enterprise/results/OPEN_SOURCE_AGENTS_20261101/core-1968d45/preservation-append-index.json)
and [failed Agent Zero business capture](../../validation/enterprise/results/OPEN_SOURCE_AGENTS_20261101/0b34730/business-verification-scope.json)
keep their original meanings.

Agent Zero's retained diagnostics record missing optional `jq`, unavailable
`sudo` installation attempts and repeated unusable model output. These are
application diagnostics; valid signatures/coverage cannot supply the missing
file event, report or business acceptance. No model response, command, result
file or evidence was repaired to make the task pass. All three frameworks have
actual installation/tool-component observations; successful business workloads
for all three, swarms and genuine GitHub patch acceptance are not established.

The actual OPA 1.22.0 + isolated OpenTelemetry SDK 1.45.2 + Collector Contrib
0.164.0 component gate passed on Mac and GitHub-hosted Linux: **21 tests, zero
failures, errors or skips**. Linux run
[41432496211](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/41432496211),
job `125234256123`, ran the real engines. Controlled policy/peer fixtures and
component timestamp fixtures are not evidence of agent behavior or actual
operating-system peer measurement. The genuine `GovernanceRun` records its
own actual operation boundaries. See the
[component proof](../../validation/enterprise/results/GOVERNANCE_20261102/components-3e6c179/source-index.json)
and [scope statement](../../validation/enterprise/results/GOVERNANCE_20261102/SCOPE.md).

The complete 18-check component/security suite at runtime source `3e6c179`
finished **16 PASS / 2 FAIL**. The separate genuine core workflow passed; its
guarded PR Agent Zero task was skipped. [Exact CI provenance and counts](../../validation/enterprise/results/GOVERNANCE_20261102/ci-3e6c179/registry.json)
retain every skipped/ignored or blocked scope separately. Gitleaks still reports
217 findings and Trivy four HIGH findings in the historical enabled Helm
render. Their result objects match the retained previously reviewed records;
no detector result is waived or rewritten. Cargo audits retain the inherited
`RUSTSEC-2026-0097` exception documented in `deny.toml`; no new exception was
added, and an audit pass is not an unqualified security clearance.

### Supported engineering pitch

VANIAN connects open-source policy and operational tracing to its existing
signed agent-execution evidence. OPA checks the permitted request before AIP
authorization; Sniffer Dog records supported Linux activity; the existing
verifier keeps unsupported claims unknown; and OpenTelemetry carries measured
controller-operation references to a standard Collector. The scope is a
reproducible engineering evaluation under a shared trusted host administrator.
See [OPEN_SOURCE_GOVERNANCE.md](OPEN_SOURCE_GOVERNANCE.md) for the executable
connection and its limits. Whole-run governance offline replay passes for
these three original profiles; production, independent custody and all-framework
business validation remain separate incomplete gates.

OPA evaluates the actual controller-measured peer and permitted read scope
before the existing AIP signer. Its decision, policy hash and decision-ID link
are unsigned controller application records; an allow result cannot bypass
the unchanged signer or signature/receipt/reconciliation rules. OpenTelemetry
exports a delayed batch of controller-operation timestamps and approved IDs,
hashes and status fields after workload cleanup. It does not create model
spans, signed kernel evidence or an authorization authority. The Collector is
stopped and reaped before complete final-file verification. Only the original
verified `records.json`, `collector-config.json`, `collector-spans.jsonl` and
`telemetry-report.json` are published from its private staging area; raw
Collector logs and failed/unvalidated output remain private. Unknown fields,
duplicate JSON keys, extra tails, wrong correlations or timestamps refuse
publication.

Independent administration still requires a separately controlled Linux
workload host and collector Linux host/trust domain, approved public anchors,
collector signing-key custody and durable retention. One disposable runner's
root/kernel/GitHub administration remains trusted. Actual installed fanotify
service qualification, installer/startup/restart/uninstall and recovery,
logical sub-agent delegation, concurrency/soak and matched overhead,
institutional key/identity operations, customer deployment and regulatory
acceptance remain unvalidated. Remote-model credentials and protected
production telemetry endpoints are configuration gates if those routes are
selected; public local inference and the completed local component checks do
not require those secrets.

## Combined-source record — PR #12 line at `9ed1662`

The following status was recorded on the PR #12 line before this merge and is
kept unchanged. It describes `9ed1662`, not the merged source.

Status: **HOSTED SOFTWARE PATH PASSED; DEPLOYMENT PARTIAL.** Combined-source
workflow [40854983596](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40854983596)
on `9ed1662` passed genuine model/tool execution, independently issued
authorization, signed receipts and task coverage, API/SDK/MCP/browser retrieval,
offline verification, actual observer interruption and fresh recovery. Positive
runs retain `CannotProve / ActionEvidenceUnavailable`; interruption retains
`CannotProve / WindowNotCovered`. See the current [acceptance report](../../validation/final_acceptance/REPORT.md)
for exact sources, original evidence, subsequent CI repairs and claim limits.
The entire assignment is not complete. Separate-host
administration, swarm qualification and production qualification have their own
status and cannot be inferred from a hosted software run.

## Historical record preserved below

The following text is retained unchanged from its recorded historical revision.


Status: **Core software path PASS in local isolation; assignment PARTIAL.**
At source `8d38d77fa3bf1c3b0670f584feaf75f34bf69a07`, one Linux workflow
executed the complete genuine agent-to-enterprise-client path, a genuine
observer-interruption trial and a fresh recovery capture. All three original
bundles passed a separate offline verification process. Separate collector
administration, framework swarms and installed customer deployment remain
independent incomplete acceptance criteria. PRs #6, #7 and #8 remain drafts.

The genuine three-profile core repeat at retained source
`8d38d77fa3bf1c3b0670f584feaf75f34bf69a07` has **PASSED**, including separate
offline verification of every original bundle. Complete component CI also
**PASS: all five workflows / fourteen jobs** at that source, confirmed
2026-10-29 16:04 UTC. The earlier e4cd07d core workflow and
main CI failures remain recorded below. Three separate manual Agent Zero task
attempts also failed; they are not included in component-CI success counts.
Current documentation/evidence changes do not modify runtime program files;
final-HEAD CI remains a separate requirement after their publication.

## Source reconciliation

| Item | Verified revision |
| --- | --- |
| PR #6 | `65b6ff7fdad5ae70546a57216a497399091c7dc7` |
| PR #7 | `bd15b8e627e5ef67ba259559ed81feb6894cde48` |
| Common ancestor | `f025a57911f7daf473cdfdcbf98d2f911df2534e` |
| Combined merge | `e3aa195def7524d6ec84d37a934beebe18b6c794` |
| Integration branch | `integration/snifferdog-complete-enterprise-validation` |
| Integration PR | [PR #8](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/pull/8), draft |

PR #6 had seven commits after the common ancestor and PR #7 had eight. Their
changed-file sets did not overlap, and the merge had no textual conflicts.
Both original PRs remain drafts. The dirty primary desktop checkout was not
modified. Later implementation and exact CI source revisions are recorded by
GitHub run metadata and the retained source/run manifests, rather than inferred
from a prior synthetic merge.

## Retained complete 8d38d77 hosted execution

[Workflow 40875323001](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40875323001)
completed successfully at exact source `8d38d77fa3bf1c3b0670f584feaf75f34bf69a07`.
Original public artifact `12897823323` has SHA-256
`2a64618ec126cc3a052fc9df3b52c6a49e71ddaa46c4f997aa643bf0133e34c2`.
[Retained originals and independent verification](../../validation/enterprise/results/E2E_40875323001/summary.json)
include the exact downloaded ZIP, all 132 original public files, original
authorization, actual receipts, signed archives/health, checkpoints, signed
reconciliation, API/SDK/MCP/browser reports and actual console captures.
Separate derived reports live under `independent-offline/`. No historical run
is substituted for these three executions.

| Actual profile | Run ID | Model calls | Signed batches / kernel events | Result |
| --- | --- | --- | --- | --- |
| Observed execution | `same-run-13d83a3d4c7d4afaf4e35abe` | 2 | 38 / 1,049 | PASS; final signed health covers the task; seven matched process references |
| Probe terminated before task | `same-run-c4e0a2ff3132eec90d0d9483` | 2 | 11 / 290, all before task | PASS negative trial; no task coverage, no process reference, CannotProve/WindowNotCovered |
| Fresh capture recovery | `same-run-51d854230c91ebb7899c520c` | 2 | 40 / 1,117 | PASS; new keys/capture epoch; final signed health covers task; seven matched references |

The earlier fully passing 7625b1d execution remains separately retained in
[E2E_40854007527](../../validation/enterprise/results/E2E_40854007527/summary.json).
Its original 132-file package and historical outcomes are unchanged. The earlier
successful d6eb35e execution remains separately retained in
[E2E_40847427090](../../validation/enterprise/results/E2E_40847427090/summary.json).
Its exact original ZIP has 132 files. One inventory annotation was corrected:
`independent-mac-verification.json` is a separate local verifier report, not an
original ZIP member. Original signed bytes and historical outcomes are unchanged.

Each profile used its own actual signed bundle through the real API, Python
SDK, TypeScript SDK, official restricted MCP client and actual Chromium console.
All exact-byte retrieval, signed-verdict, OpenAPI, tenant404, Reader403 and
logout checks passed. Each separately verified original authorization, gateway
receipt, checkpoint and canonical signed reconciliation, with zero archive
findings on another Mac process and no model/API/network dependency. All cleanup
checks passed. Original public bytes and separate derived outputs are labeled.

Observed and recovery process identities are `Match` (seven references each), and
actual tool request comparison is `Agrees`. Kernel findings remain
`CannotProve/ActionEvidenceUnavailable`, with full authorization TTL
`WindowNotCovered`; actual-task coverage was evaluated separately. During D,
the collector continued running and signed a fresh final health record with its
old coverage endpoint: its state was still `Active`. The evaluator rejected
coverage of the later task despite that historical state. No fabricated
`Degraded` state, audit promotion or silent backfill was used. Recovery was a
fresh experiment, not same-key daemon restart-continuity qualification.

## First genuine workload

The reusable path is the existing LangGraph loan-document agent, actual pinned
ContextForge, a genuine MCP read subprocess, existing Sniffer Dog sensors and
existing enterprise clients. Synthetic customer records are safe test data;
model responses, tool requests, tool execution and kernel events must be real.
The task is to read synthetic loan 1 and recommend human review without issuing
an approval or modifying a banking record.

The local CPU model is `llama3.2:1b`, manifest SHA-256
`baf6a787fdffd633537aa2eb51cfd54cb93ff08e28040095462bb63daf552878`.
The bootstrap validates the exact public Ollama archive, model manifest and
every model blob. No cloud API key is used, cloud inference is disabled, and
the measured workload network has no external route. API spending is zero;
CPU, memory, process count and execution time remain bounded.

`same-run-validation.yml` records the source commit, actual model/task,
controller-measured process identities, signed expectation, signed gateway
receipts, original signed observation/health archives, external checkpoint,
actual signed reconciliation and separate evaluation annotations. It sends
that same bundle through the real API, both SDKs, official MCP client and
existing console. A returned model message is insufficient for success.

## Evidence and failure reporting

Public successful or failed run artifacts are under the workflow's
`same-run-evidence-<run-id>` artifact. Private keys, API tokens, provisioning
files and unrestricted service logs are excluded. Downloaded evidence and
final executed results are retained under `validation/enterprise/results/`.
The observer anchor and checkpoint are retained before/independently from
untrusted export and are never selected by submitted archive bytes. Their
GitHub provenance is not independent institutional custody.

Required output includes the actual same-run bundle, independent trust file,
offline archive/evaluation results, signed reconciliation, audit comparison,
negative verification results, model/operator manifests, SDK/MCP result and
browser result. Failed attempts retain a sanitized failure manifest and any
original signed partial archives; they are not rewritten as passing runs.

## Actual executions and retained failures

GitHub-hosted Linux allocation resumed after the repository became public.
These are actual attempts; their original artifacts remain preserved. Each
linked summary includes source/run provenance, GitHub artifact SHA-256 and
individual file hashes. Private keys, tokens and unrestricted logs are excluded.

| Source / run | Actual outcome | Original public evidence |
| --- | --- | --- |
| `64e3cd0` / `40740307858` attempt 2 | Bootstrap manifest mismatch; no agent | [Failure](../../validation/enterprise/results/E2E_40740307858_ATTEMPT2/summary.json) |
| `e2cd2d6` / `40745805805` | Model runtime ancestor permission failure; no agent | [Failure](../../validation/enterprise/results/E2E_40745805805/summary.json) |
| `3f025d2` / `40748072732` | Two model calls and real tool; strict coverage refused | [Partial archives](../../validation/enterprise/results/E2E_40748072732/summary.json) |
| `4ca5a4d` / `40749929151` | Genuine task completed; queued scheduler evidence in next batch caused strict coverage refusal | [Partial archives](../../validation/enterprise/results/E2E_40749929151/summary.json) |
| `e0f881e` / `40752840365` | Genuine task, binding, task coverage, signed join, offline checks and negatives passed; API correctly refused unwrapped signing-key custody | [Original evidence](../../validation/enterprise/results/E2E_40752840365/summary.json) |
| `a59fde4` / `40753922392` | Gateway account setup failed before agent; exact HTTP response not retained and remains unknown | [Failure](../../validation/enterprise/results/E2E_40753922392/summary.json) |
| `a6da6e5` / `40755309307` | Genuine task and signed coverage/join passed; client command failed at an unretained substage | [Original evidence and separate verification](../../validation/enterprise/results/E2E_40755309307/summary.json) |

The earlier capture fix added a second scheduler drain after connector reads,
but the retained 7625b1d component failure exposed the inverse arrival order.
Acquisition now checks pending actual exec witnesses in both directions before
flushing the same unsent batch. It can acquire at most 256 additional actual
events across both sources, in eight fair rounds of at most 16 events per
source. Nonblocking reads check a 20 ms scheduling budget; OS scheduling and
measurement can finish late, but no new read starts after a budget expires.
Initial exec-source drains remain bounded to 4,096 events each. Every original
event, sequence, timestamp and loss report is retained. Budget exhaustion emits
the original records without an invented match. Collector comparison, trust and
coverage rules are unchanged; missing evidence can still produce conservative
unknown. Seven acquisition regressions pass, including the actual original
5,838 ns witness ordering and refusal after an exhausted missing-witness case.
The e4cd07d hosted observer component subsequently passed on Linux, as
recorded below; its separate core workflow still failed recovery receipt
acceptance. The later 8d38d77 three-profile core repeat now passes, including
fresh recovery; all fourteen component-CI jobs at that source also pass.

The API harness now provides a random private wrapping passphrase, preserving
the existing production custody guard. The revised gateway password generator
has 256.7 bits of entropy and passed 2,000 actual upstream-validator trials;
the old generator independently failed 130/2,000 trials. That does not establish
which HTTP response the earlier failed run returned. Separate local reproduction exposed an early Reader refusal transport race and
a CSP-incompatible browser wait; the original Linux substage is unknown. These
client defects do not require changing authorization or CSP.

### Supported finding and performance

At exact source `a6da6e590030a41b6b8ef025bc6c050f6fe03dfe`, actual run
`same-run-77b363755683fce54c6f36b7` retained 39 signed batches and 1,116 kernel
events. Another process on Mac, with original bytes and separately supplied
public trust/checkpoint configuration, verified zero archive findings and valid
authorization, receipt, checkpoint and original signed reconciliation. Process
identity was `Match` (four references); tool request comparison was `Agrees`.

The kernel finding remains **`CannotProve/ActionEvidenceUnavailable`** for the
application-level tool action. Full authorization-TTL availability remains
**`WindowNotCovered`** because the 30-second decision lifetime extends beyond
the task capture. Signed Active coverage for the actual task interval passed
separately. Neither TTL nor coverage requirements were reduced. The tool read
and gateway `Forwarded` receipt do not prove business success or delegation.

An actual changed-parameter stimulus received a signed gateway `Refused`
receipt without a second upstream read. Nine captured-record negative checks
and seven archive-mutation checks passed. These are controlled verifier tests,
not additional adversarial agent executions.

The retained `e0f881e` attempt measured a 11.936-second resource interval within
a 15.692-second controlled task window; probe CPU 1.31 seconds and 4,888 KiB lifetime peak RSS; collector CPU 0.36 seconds and
24,180 KiB peak RSS; workload cgroup peak 2,619,273,216 bytes. Its 1,135 events
occupied 786,011 archive bytes over 47.439 seconds (23.925 events/second).
Event-to-attestation latency was 88 ms minimum, 1,085 ms median, 2,151 ms p95
and 2,292 ms maximum. CLI evaluate-and-sign/offline-evaluate wall times were
863.615/845.428 ms including startup and all verification. No matched baseline
exists, so causal observer overhead and task impact remain unknown. Original
`performance.json` records measurement scope and limits.

Earlier d6eb35e positive measurements: actual task 25.638 seconds; metric interval
21.419 seconds; probe/collector CPU 3.14/0.77 seconds and lifetime peak RSS
4,680/24,116 KiB. Workload cgroup CPU was 36.064566 seconds and lifetime peak
memory 2,166,542,336 bytes. Archives used 700,399 bytes for 1,006 events;
event-to-attestation latency was 1,102 ms median, 4,609 ms p95 and 4,615 ms
maximum. CLI evaluate-and-sign/offline-evaluate wall times were
903.513847/915.115131 ms. Recovery metrics and exact counter scope are in its
own `performance.json`. D's archive ends before its task, so archive event rate
and latency cannot measure that interrupted task. A matched unobserved baseline,
causal overhead and isolated reconciler CPU remain unknown.

Historical 7625b1d positive measurements: actual task 25.799 seconds; metric
interval 21.728 seconds; probe/collector CPU 4.46/0.81 seconds and lifetime peak
RSS 4,840/23,864 KiB. Workload cgroup CPU was 36.578885 seconds and lifetime
peak memory 2,166,460,416 bytes. Archives used 708,886 bytes for 1,024 events;
event-to-attestation latency was 1,105 ms median, 2,990 ms p95 and 3,037 ms
maximum. CLI evaluate-and-sign/offline-evaluate wall times were
935.667376/940.655304 ms. These are observed counters and timings, with no
matched baseline or causal overhead claim.

Retained 8d38d77 positive measurements: actual task 19.700 seconds; metric interval
16.022 seconds; probe/collector CPU 2.31/0.49 seconds and lifetime peak RSS
4,860/24,048 KiB. Workload cgroup CPU was 24.299519 seconds and lifetime peak
memory 2,167,963,648 bytes. Archives used 737,693 bytes for 1,049 events over a
47.121-second claimed capture span. Event-to-attestation latency was 60 ms
minimum, 1,087 ms median, 2,798 ms p95 and 2,804 ms maximum. CLI
evaluate-and-sign/offline-evaluate wall times were 1,004.273759/1,013.344772 ms,
including startup and all verification. Recovery's actual task was 19.153
seconds with a 15.533-second metric interval; its own
[performance.json](../../validation/enterprise/results/E2E_40875323001/same-run-recovery/public/performance.json)
retains separately scoped counters. Service memory peaks include initialization;
CPU deltas cover only their declared metric interval. No matched unobserved
baseline exists, so causal observer overhead and task impact remain unknown.
D's archive still ends before its task and cannot measure that task's event rate
or latency.

## CI evidence and unexecuted checks

The 8d38d77 core workflow 40875323001 and all three independent offline bundle
checks passed. All five component-CI workflows / fourteen jobs also passed at
that source, including [main CI 40875322994](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40875322994).
Debug had 3,262 passed / zero failed / seven ignored; release had 3,264 / zero /
five. Each profile separately had two passed / two ignored doctests. `g14_04`,
`b05` and `b13` passed both profiles; twenty focused release `g14_04` repetitions
also passed. ContextForge policy tests were 11/11, with 27 actual MCP
interoperability checks; harness contracts were 48 and Python SDK tests 76.
One PR-event Agent Zero genuine task was skipped by its manual guard and is
excluded from those fourteen successful jobs. Three separate manually executed
Agent Zero tasks remain failures. Final-HEAD CI is required after the
documentation/evidence-only snapshot. [The retained CI registry](../../validation/enterprise/results/CI_8d38d77/summary.json)
records exact jobs, source/PR tree equality and ignored checks. Historical results
below keep their actual source and scope; passing current checks do not rewrite older failures.

At exact source `d6eb35e4de11fbec10953e5ed00bd934f1cc02d7`, all five
component/CI workflows and 14 jobs passed, plus the complete three-profile
genuine workflow 40847427090. The PR-event-only Agent Zero genuine task is
separately skipped by its manual-input guard; manual run40848104456 is a
different execution, not part of those 14 successes. The
[d6eb35e registry](../../validation/enterprise/results/CI_d6eb35e/summary.json)
records exact source/checkout tree equality, job URLs, artifacts and scopes.
No dynamic Advanced Security run existed for d6 at that inspection; its prior
a6 success remains historical. Further source changes require final-head checks.

At source 7625b1d the three-profile genuine workflow passed and its three
original bundles independently verified offline. A separate PR observer component
job failed and remains a failure: [original artifact and analysis](../../validation/enterprise/results/OBSERVER_40854007255_FAILURE/summary.json).
A real scheduler exec in batch 32 and its connector witness 5,838 ns later in
batch 33 crossed the acquisition boundary. Strict same-batch verification marked
scheduler integrity Unverifiable and reset coverage, with zero counted drops.
The original controller did not retain its exact failed task interval, so that
interval remains unknown. No old Active health record or rewritten archive is
used to turn this result green. The bounded acquisition fix subsequently passed
the e4cd07d hosted observer component; that later component success does not
erase the original failure.
The [7625b1d CI registry](../../validation/enterprise/results/CI_7625b1d/summary.json)
records 13 passing jobs, this one failed observer job and one guarded manual-task
skip; it is explicitly not all green.

Combined source passed all five CI/component workflows (14 jobs) at `3f025d2`,
`e0f881e` and `a59fde4`; `4ca5a4d` passed the four workflows run there. Exact
source, PR checkout tree, jobs, artifacts and scopes are in the retained
[3f025d2](../../validation/enterprise/results/CI_3f025d2/summary.json),
[4ca5a4d](../../validation/enterprise/results/CI_4ca5a4d/summary.json),
[e0f881e](../../validation/enterprise/results/CI_e0f881e/summary.json) and
[a59fde4](../../validation/enterprise/results/CI_a59fde4/summary.json) registers.
Those green checks do not erase failed genuine integration jobs. Further source
changes require final-head CI again.

At historical source d6eb35e, each debug invocation had 3,254 passed / zero
failed / seven ignored; release had 3,256 / zero / five. Each profile separately
ran two passing and two ignored doctests. Coverage reran debug. Do not sum
profiles/jobs as unique tests; later e4cd07d failures/counts are recorded below.
`g14_04` passed 20/20 focused release repetitions; 4,096 startup-race trials
had zero pre-readiness identity changes, and wrong-process regression passed.
The fix waits for actual child readiness before binding, preserving identity
verification.

Retained historical executed checks include formatting, strict Clippy, Python
SDK (76), PostgreSQL
(142 default passes plus 14 explicit storage controls), enterprise Rust (414
default plus two explicit HTTP tests), strict TypeScript and two tests, actual
ContextForge interoperability (27) and five policy tests, harness contracts
(48 on 7625b1d), real observer smoke, the existing five-act RBI rehearsal, staged package
lifecycle and supply-chain checks. Exact per-job counts remain in each register.

Ignored/blocked results are separate: PostgreSQL benchmark was not run; 14 of
its 17 default ignores run explicitly and two HTTP tests run in enterprise CI.
Parity/sample/timing helpers and two documentation examples remain ignored;
two debug timing skips pass in release. RED reports 43 runnable reproductions,
two notes and ten blocked rows, not re-execution of those privileged rows.
Cargo audit/deny retain existing policy and visible duplicate/wildcard warnings.
At those historical inspections the separate Security workflow was `disabled_inactivity`; those runs did not
execute Gitleaks or Trivy.

## Acceptance register

The execution/client PASS rows below refer to the fully passing retained
8d38d77 workflow 40875323001. All fourteen component-CI jobs also passed that
source. The earlier e4cd07d recovery/release failures remain retained; final-HEAD
CI after the documentation/evidence-only snapshot is a separate gate.

| Property | Retained evidence and remaining requirement/status |
| --- | --- |
| Combined source build and CI | PASS at 8d38d77: five workflows / fourteen jobs, separate guarded manual-task skip; 7625b1d observer and e4cd07d release failures retained; final-HEAD CI after documentation/evidence-only snapshot remains required |
| Genuine model/tool workload | EXECUTED: two model responses and actual synthetic read/output retained |
| Independent signed authorization | PASS on actual run under distinct decision keys in shared-root profile |
| Actual signed gateway receipt | PASS: actual Forwarded request and controlled Refused mismatch |
| Linux activity and coverage | PASS for actual task and measured processes; full authorization TTL remains WindowNotCovered |
| Same-run join and signed finding | PASS for all three actual Linux bundles and separate Mac verification; supported kernel limitations remain visible |
| API / SDK / MCP / console | PASS on Linux for each actual positive/interrupted/recovery bundle; exact bytes, role/tenant refusals and browser verified |
| Separate collector administration | INCOMPLETE on one hosted VM |
| Genuine Agent Zero / DeerFlow / OpenHands swarms | Not established by the LangGraph run |
| Customer clean-host / Kubernetes / air-gap qualification | Separate unexecuted operational gates |
| Production or regulatory approval | Not established |

See [SECURITY_ACCEPTANCE.md](SECURITY_ACCEPTANCE.md) for A–G cases and
[PRODUCTION_GAPS.md](PRODUCTION_GAPS.md) for the remaining requirements.

The exact `a6da6e5` component CI rerun also passed all five workflows/14 jobs;
its [register](../../validation/enterprise/results/CI_a6da6e5/summary.json)
records source/checkout tree equality and exact counts. GitHub's separately
managed Advanced Security PR review passed that head. It is an AI review of
changed regions, not Gitleaks, Trivy, a whole-repository audit or certification.
Its historical `3f025d2` run failed because its monthly model quota was exceeded;
that failure is preserved separately from component results.

## Separate client replay over the actual Linux run

After correcting the client upload handling and replacing browser string-eval
waits with CSP-compatible locator assertions, the complete existing API, both
SDKs, official MCP client, exact raw-bundle retrieval, signed-verdict retrieval,
tenant/role refusals and actual Chromium console/logout checks passed on Mac.
The service CSP and authorization rules were preserved. The replay used the
original Linux run bundle, SHA-256
`44669786c5127422216b2586f40b5cf55f261c6d45c3938e02f5672b72eaf077`.
It did not execute another agent or model, create a new observation, or replace
any original signed record. [Report, screenshot and provenance](../../validation/enterprise/results/E2E_40755309307/independent-client-replay/)
identify the separate client host, binaries and pending client patch digest.
The original Linux workflow failure remains a failure. Subsequent workflow
40847427090 passed the fresh full positive path, live interruption and fresh
recovery; its own original evidence is retained separately above.

A manual `genuine_task=true` input on the existing Agent Zero build workflow
now provides a restricted zero-cloud-spend attempt at the actual Click issue
3652 using its existing launcher/harness and verified image. It stages the real
issue/repository/test dependencies before network isolation; no solution is
supplied. Memory recall is explicitly disabled through upstream configuration,
and embedding is unvalidated. A returned patch remains `REVIEW_REQUIRED` until
independent restricted patch/baseline/regression review passes. Three actual
attempts are retained below; none establishes a passing software task.

## Actual Agent Zero attempt and follow-up

[Manual run40848104456](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40848104456)
at d6eb35e executed four successful framework-period model requests, excluding
two separately counted policy inferences. The framework exited 0 but supplied
no patch for the actual pinned Click-3652 task. Its observation acceptance
failed: no signed Active epoch covered the whole task, no workload-bound file
event, and an exact audit-reference mismatch. It is **not an accepted framework
integration**, despite real inference and valid archive signatures.

[Original failed evidence and independent verification](../../validation/enterprise/results/AGENT_ZERO_40848104456/summary.json)
retain 545 signed batches, 34,050 kernel events, 35 health records and the
external checkpoint. Another local verifier found zero integrity findings.
That does not establish task success, full coverage, business semantics or
logical delegation. A real cross-sensor boundary mismatch in batch 291 reset
its coverage epoch; it was not waived. The missing-patch cause remains unknown
because the original framework response/log was not exported.

The Python audit reference incorrectly used the first exec batch's clock;
Rust uses each event's own signed batch clock. Correcting the exact conversion
removes the false one-ms mismatch without adding tolerance or dropping records.
The independent derived reevaluation still fails coverage and file-event gates.
The shared helper now also requires the final retained health record, rejecting
backwards chronology and older Active fallback; regression tests cover these
cases and keep the original d6 profile results true/false/true.

Source inspection identified a container file-observation defect: a
`FAN_MARK_MOUNT` watch on the host workspace mount does not see access through
Docker's different bind mount. The corrected harness starts the trusted waiting launcher,
marks `/proc/<pid>/root/work`, verifies the same process/workspace, obtains
signed readiness, then releases the existing task gate. It preserves the six
sensors and mount-only scope. Bootstrap execs are outside the task window and
cannot satisfy its tool-execution gate. This follows the
[Linux fanotify mount semantics](https://man7.org/linux/man-pages/man7/fanotify.7.html).
The second actual attempt below confirms a bound file event through that mount.
No previous archive is rewritten.

The second zero-credential attempt retains bounded original adapter diagnostics
marked SELF_REPORTED; no response artifact was produced and the framework exited
1. Those diagnostics do not satisfy independent patch/baseline/regression
acceptance. No remote API secret, cloud inference, memory/embedding validation,
DeerFlow or OpenHands execution
is claimed by this run.


### Second actual Agent Zero attempt

[Run40854020439](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40854020439)
at 7625b1d passed image, release-regression and hosted-observer prerequisites,
then failed its genuine task. It made five successful framework-period model
requests, excluding two policy inferences, exited 1 and produced no patch.
[Original ZIP, original public files and independent verification](../../validation/enterprise/results/AGENT_ZERO_40854020439/summary.json)
preserve artifact12889386620, SHA-256
`62f70f533e3b1bc26b2bc1a1189cab3ca6e14fc55a197ee21a909e56c8121773`.
Another process verified 289 signed batches, 23,210 kernel events and 20 health
records with zero integrity findings and the original external checkpoint.

The task interval is COVERED with zero reported drops, two measured process
instances, one workload-bound file event and seven socket-send events. The
mount correction therefore has actual runtime evidence. No workload-bound
ProcessExec occurred, so that gate remains failed. Audit separately recorded
150 failed exec attempts; absence of a successful bound exec is not absence
of syscall attempts. Its original framework log, retained only as SELF_REPORTED,
records five plain-text replies, tool-call reminders and termination after five
unusable model responses. This establishes this preset's observed protocol
failure, not a general model-capability result. No patch, accepted software
repair, authority/gateway join for this framework or swarm validation is claimed.
The third attempt requested native JSON-object generation for chat only, with
utility text generation unchanged. Exact pinned Agent Zero forwards model
kwargs to LiteLLM1.104.0; that provider maps response_format json_object to
Ollama's native top-level format=json on /api/generate. The real capability
preflight uses that same route and parses an actual ready JSON response. No
tool name, action or software solution is supplied. Context truncation is not
established by the retained logs. The third attempt actually exercised this
configuration and timed out, as recorded below; JSON validity alone establishes
neither framework tool behavior nor independent task acceptance.


## Later e4cd07d failures and repaired component checks

At `e4cd07d906ed2c5661e7909e2c02559e100b26bf`, the fresh hosted observer
component passed: 52 signed batches, 988 kernel events, zero reported loss,
zero nonverified integrity entries and a final sequence 52 health seal. Original
ZIP artifact12889932975 has SHA-256
`427c431dec5e1f8575640be66d2879fee0ef3e5c65b16416cc6fa03f839eacdb`.
[Originals and separate offline verification](../../validation/enterprise/results/OBSERVER_40857979569_SUCCESS/summary.json)
verify the original public anchor, checkpoint and zero archive findings. This
is an OS component test, not another autonomous agent workload.

[Fresh core workflow 40857979540](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40857979540)
failed overall. Its actual positive profile and interruption trial passed all
clients and separate offline verification; recovery executed two real model
calls and the real loan1 tool, but had no Forwarded receipt. Its only retained
receipt is the signed controller mismatch refusal. No missing receipt, bundle
or signed reconciliation is reconstructed. Original artifact12889854470,
SHA-256 `68738de03bde84ec0a52fd185dee28440d6f609f01e1842cfa28addc69388a03`,
and all 124 original files remain in [the failed workflow register](../../validation/enterprise/results/E2E_40857979540/summary.json).
Recovery archive integrity/checkpoint verification passes, but the complete
join remains unavailable. Passing profiles do not turn the workflow green.

A separate controlled reproduction using the exact pinned CPEX0.1.4 showed
that replacing ContextForge's cached tenant manager changes PluginRef UUIDs,
losing pre-call data stored in plugin-local context. The actual failed runner's
TTL crossing was not retained and remains unproven. The necessary integration
repair uses public request-global state, scoped to the outer request, and a
None consumption sentinel. An atomic existing-journal pending-to-receipting
transition prevents duplicate callbacks from issuing twice. Missing/consumed
state explicitly reports CannotProve. Cache expiry, authorization, trust and
cryptographic rules are unchanged. Eleven real-CPEX authorization tests and
all 27 actual ContextForge/MCP interoperability checks pass locally; these are
component tests without model/kernel claims. [Reproduction and repair evidence](../../validation/enterprise/results/REPAIR_e4cd07d/summary.json)
keep that distinction visible. The subsequent 8d38d77 Linux repeat passed all
three genuine core profiles, including recovery and all enterprise clients,
with independent offline verification. That fresh result does not reconstruct
the missing receipt in the older failed run.

The e4cd07d main CI also failed a release fixture: `b05_another_observers_records_do_not_bind`.
The unchanged failure reproduced locally. Two fast fixtures shared sequence
and millisecond health metadata, so a metadata-only structural assertion had
no mismatch. The fixture now signs explicitly distinct metadata, retaining the
original assertion; an added collision regression requires actual other-key
signature refusal and proof-envelope refusal when metadata intentionally
coincides. Production verification is untouched. Release binding13/13,
128 repetitions each of the repaired test and collision test, and strict
Linux-target Clippy pass. The [e4cd07d CI register](../../validation/enterprise/results/CI_e4cd07d/summary.json)
remains failed: debug 3261/0/7 ignored; release 3262/1 failed/5 ignored; each profile
also 2 passed/2 ignored doctests. g14_04 passed both profiles and 20 focused repeats.

### Third actual Agent Zero attempt

[Run40857993677](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40857993677)
at e4cd07d passed all prerequisites, then exceeded the actual 900-second runtime
budget. Six successful framework-period generation requests occurred, excluding
two real capability probes. Native JSON configuration was requested and the
preflight returned valid JSON; the actual framework response bodies were not
retained, so their validity/tool behavior is unknown. No patch, verification
report, completed response or bound successful ProcessExec was produced.
The bounded adapter diagnostic contains only its self-reported start record;
the timeout's underlying framework/model cause remains UNKNOWN.

[Original ZIP, 18 original files and fresh offline verification](../../validation/enterprise/results/AGENT_ZERO_40857993677/summary.json)
retain artifact12890644634, SHA-256
`2a1b5f1852a1e3205b81b6e6175fb217b331f860d3dc105b00716e224663fefa`.
Its453 signed batches,29,436 kernel events and 32 health records verify with zero
findings and matching original checkpoint hashes. Timeout prevented normal
final task/audit acceptance; latest signed health seals sequence 452 while the
final batch is453. Integrity alone cannot promote this incomplete coverage or
the unaccepted software task. Agent Zero, DeerFlow/OpenHands and swarms remain
unvalidated. An approved model/task configuration and retained incremental
framework diagnostics are separate follow-up requirements; no API secret is
needed to reproduce the failed public CPU-model profile. The unchanged profile
has not been dispatched for a fourth task in this validation cycle.

Read-only GitHub API inspection at 2026-10-29 12:43 UTC, rechecked at 12:44 UTC,
showed an empty repository secret-name list. The named `snifferdog-validation`
environment still had no protection rules or branch restriction and allowed
administrator bypass. It is not protected model-credential approval. The failed
local-model attempts consumed no model API credential. Any remote model path
requires approved restricted secrets, exact model/endpoint configuration, expiry,
tested hard spending limits and controlled egress; model/task suitability and
incremental diagnostic retention also require software validation.


## Later publication check and diagnostic repair

The later publication revision `d5c39dd846c17114f6bb4a8693100e02af8a80d0`
passed all five component workflows / fourteen jobs, with one separately guarded
manual-task skip. Debug had 3,262 passed / seven ignored; release had 3,264 /
five ignored, and each profile separately passed two doctests with two ignored.
[Its CI register](../../validation/enterprise/results/CI_d5c39dd/summary.json)
records exact source/PR tree equality and all remaining ignored/blocked scopes.
[Core workflow 40908849601](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/40908849601)
also passed all three genuine profiles, all ten client checks per profile and
separate offline verification of each original bundle. The exact original ZIP,
all 132 originals and separately labeled verification outputs are retained in
[E2E_40908849601](../../validation/enterprise/results/E2E_40908849601/summary.json).
Positive/recovery had 32/36 signed batches and 1,144/988 kernel events with four
matched process references each and actual-task coverage. The interruption
profile had 11 batches / 296 events, no process reference and no task coverage.
Kernel application findings remain CannotProve/ActionEvidenceUnavailable for
positive/recovery; their longer authorization TTL is still WindowNotCovered.
This is shared-root/kernel local isolation, with no new framework/swarm or
independent-custody acceptance.

This follow-up repairs Agent Zero diagnostic loss: the unchanged 900-second
root controller could preempt the former finally-only log export. That design
race does not establish the underlying cause of the old task timeout. The
adapter now fsyncs bounded incremental original SELF_REPORTED snapshots using
the pinned public update-cursor API, plus allowlisted configuration/stage
markers. Updates are explicitly non-atomic and cannot become independent
execution evidence. Limits, typed failure markers and original-record retention
are tested; no rejected payload or exception text is exported. All 60 portable
harness tests pass, including 12 focused diagnostics tests and an actual
controlled subprocess kill before finally. [Component repair record](../../validation/enterprise/results/DIAGNOSTICS_REPAIR_d5c39dd/summary.json).
Fresh image API smoke and a new genuine task are separate requirements; model,
900-second deadline, resources, network restrictions and evidence/acceptance
rules are unchanged. Three historical Agent Zero task failures remain failures.

Seven derived CI image-size annotations were corrected after their parser
selected the first upload progress marker. All eight audited image digests
match GitHub metadata and final upload logs; these are service-reported digests,
not locally downloaded full-image hashes. [Correction register](../../validation/enterprise/results/ARTIFACT_PROVENANCE_CORRECTIONS/summary.json).
No historical test outcome, original archive or signed record was changed.
The existing Security workflow was restored from GitHub's inactivity pause;
Gitleaks/Trivy did not run on d5c39dd and require fresh results on the next
revision. Every code follow-up still requires exact-final-HEAD CI.

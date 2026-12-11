# Console controls qualification

The original console was `971fb77cdcb66abbef397c173d182b7117fa335f`. The repaired console is `856b566c7b233fc72259550ca0a82b7a8d6aded8`. The paired run used backend `af22332e934d6dfd4a2a40bf5c1cc771e81681f3`. The Worker SHA-256 was `7fa37507d25b2d7cd4a479ce1fdede1f9102a172eb2f78532a27aec389b08f4e`. [Console revision](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/commit/856b566c7b233fc72259550ca0a82b7a8d6aded8) · [Hosted console verification](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48628699802)

## Local results

| Check | Measured result | File in the evidence archive |
| --- | --- | --- |
| Built Worker Playwright suite | 87 passed in 4.4 minutes, with 0 failures, skips or retries. This total includes all 46 navigation routes and seven signed archive checks. | `final/console.log` |
| Native and adapter suite | 30 passed, 0 failed, 0 skipped. Typecheck and Worker build passed. | `final/console.log` |
| Paired gateway | 8 MCP calls, 5 blocked, 3 forwarded. The tests exercised 5 record controls on each of 7 screens, switched between Servers and Tools and scans, and verified an unenrolled subject saw zero rows. | `final/gateway.log` |
| Gateway rows | Identity & Authorization 16, Evidence & Audit 19, MCP Servers 1, AI Agents 1, Agent Inventory 1, Policies 2, Alerts 13. | `final/gateway.log` |
| Touch emulation | 16 of 16 actions passed on Chromium 158.0.8127.0 for Linux. The original Worker also passed these 16 smoke checks. | `final/touch.json`, `before/original-touch.json` |
| Production npm audit | 0 vulnerabilities across all severity levels. | `final/npm-audit.json` |

The separate local Storybook build stopped when the sandbox denied `uv_interface_addresses`. Its stderr is in `local-optional/storybook.log`. The hosted workflow runs Storybook on Linux. [Hosted run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48628699802)

Download the archive for raw logs and machine-readable Playwright and touch reports. The `focused/` directory contains the incremental runs. Use `final/` for results on the repaired revision. [Raw evidence](qualification.zip) · [SHA-256 checksums](SHA256SUMS)

```bash
sha256sum -c SHA256SUMS
unpack=$(mktemp -d)
unzip -q qualification.zip -d "$unpack"
(cd "$unpack" && sha256sum -c SHA256SUMS)
```

## Corrected controls

| Defect | Failing behavior | Verified behavior |
| --- | --- | --- |
| I-D7 | The Worker replaced an authenticated unsupported-view response with 503. Redirects and invalid provenance returned 502. The adapter mishandled broken, oversized and malformed responses and returned sensitive synthetic field values. | The 32 unsupported routes return 501. Unauthorized access returns 403. Missing or unverifiable data returns 503 with no rows. Tests exercise declared and streamed size limits and check redaction in rows, selected records, references, sensors and filter options. |
| I-D8 | Navigation dropped the active scope. A failed live poll left an open drawer with the last observation, and failed form submissions did not give callers a usable retry. Record export and Follow lacked fresh evidence after an interruption. | Navigation preserves the current selection. The UI withdraws stale rows, provenance and drawer details. Retry fetches the source again, metadata export rechecks the selected record, and failed role and evaluation requests can be resubmitted. |
| I-D9 | Filters stayed open after a second click. Analytics and FinOps drill-downs lost their selected period or dimension. A treatment request could show output for a superseded demo sample. Policy search, ordering, workspace shortcuts and onboarding links did not preserve the intended action. | Tests check the destination query, returned rows and treatment result. Policy ordering operates on the full registry, workspace shortcuts follow the current environment, and the two bundled onboarding guides are checked by SHA-256. |
| I-D10 | Keyboard selection did not expose the selected graph record and its evidence for inspection. | Pressing Enter selects the named node. Inspect opens its record details and relationships. |
| I-D11 | CSV export could combine repeated pages, changed provenance or records outside the selected period. Changing roles during an export left the previous request active. The runtime baseline action did not deliver a complete scoped file. | The CSV and baseline tests compare downloaded contents with the reader’s scoped records. A duplicate page, changed source, bad date window, failed reader or changed role produces no download from the invalidated selection. |

On the original Worker, 12 focused shell, detail, graph and module cases failed an assertion and four timed out. The `before/` reports identify each case and its failing step. The paired CSV regressions in `export-scope-before.log` and `export-scope-after.log` are separate from those original-Worker runs. The first five-case adapter suite recorded one pass and four failures before the fix, then five passes. The six-case follow-up recorded four passes and two failures on the intermediate adapter, then six passes.

## What the browser checks

| Surface | Observable result |
| --- | --- |
| 46 existing routes | A sidebar link opens each route in Demo. Tests click the available screen controls. For record tables they compare sort and pagination to the Worker response, inspect row details, check filters and read the downloaded CSV. Home opens Security Posture. Policies opens its editor. |
| Unavailable Live reader | All 14 connected routes return 503 and withhold rows when the test reader has no data. Retry issues a fresh request. The 32 Demo-only routes receive the authenticated reader’s 501, show the unsupported view and allow an explicit switch to Demo. |
| Seven connected archive routes | A Linux fixture records its own process. The native verifier and tenant-bound reader supply the records. The browser opens one row per route, checks its evidence and downloads its authorized metadata. Attempted writes through the Worker return 409. |
| Seven connected gateway routes | The paired gateway command generates MCP traffic, supplies the resulting records to the console reader and exercises its controls. The route counts and browser results are in the retained gateway log. |
| Narrow touch screens | At 360 × 800 and 393 × 852 CSS pixels, Chromium emulates touch at 2× device scale. The test taps navigation, record and policy controls, changes role and environment, retries a failed read and explicitly restores Demo. The report records browser version, touch points, viewport width, scroll width and Worker digest. Physical devices and other browser engines fall outside this run. |

The eight proposed screens have no routes in this revision. The controls tests cover the actions and states named in the reports. Demo actions operate on synthetic data.

## Reproduce on Linux

Use a full checkout of each branch. Set `BACKEND_ROOT` and `CONSOLE_ROOT` to their absolute repository paths. The console verifier needs a readable `/proc`, Node 22.13 or later, OpenSSL and the native Rust toolchain specified in `scripts/verify-aip-console.mjs`. The browser defaults to Playwright’s installed Chromium. Set `VANIAN_CHROMIUM` to the absolute path of another compatible Chromium executable to repeat the run with that binary.

```bash
app="$CONSOLE_ROOT/apps/vanian-console"
evidence="$BACKEND_ROOT/docs/integration/evidence/console-controls"
cd "$app"
npm run install:ci
npm audit --omit=dev --json
npx --no-install playwright install chromium
npm run verify:aip-console
node "$evidence/touch-controls.mjs" "$app" "$PWD/touch-report.json"
cd "$BACKEND_ROOT"
deploy/gateway/demo.sh --console-test "$app"
```

The console verifier runs typecheck, builds the Worker, verifies native golden cases and runs the complete Playwright suite without retries. `AIP_CHECKOUT` can identify a full checkout containing the native fixture revision. For prebuilt native fixtures, supply all three absolute paths in `OBSERVER_VERIFIER`, `AIP_EVALUATOR` and `SELF_SAMPLE_GENERATOR`. Their SHA-256 digests appear in the verifier output.

## Reproduce the regressions on the original Worker

The original console revision was `971fb77cdcb66abbef397c173d182b7117fa335f`. Use a fresh worktree at that revision, build its original Worker and copy only the repaired checkout’s tests into it. `CONSOLE_ROOT` must point to the repaired checkout. The first command group below creates the baseline in a new temporary directory. The two test commands that follow are expected to report failures on the original implementation. The original five-case adapter reproduction and the later six-case provenance-specific before/after runs are retained separately.

```bash
before=$(mktemp -d)
git -C "$CONSOLE_ROOT" worktree add --detach "$before/baseline" 971fb77cdcb66abbef397c173d182b7117fa335f
old="$before/baseline/apps/vanian-console"
cd "$old"
npm run install:ci
npm run build
cp "$app/tests/live-controls.test.mjs" tests/
cp "$app/tests/ui/"{shell-controls,detail-controls,export-scope,module-controls}.spec.ts tests/ui/
cp "$app/tests/ui/console.spec.ts" tests/ui/graph-baseline.spec.ts
node --test tests/live-controls.test.mjs
```

In the same shell, run the focused browser cases with their normal Playwright expectation timeouts. The retained baseline browser runs used an 18-second per-case timeout and zero retries. The graph scan selects the keyboard regression from the copied console spec.

```bash
npx --no-install playwright test tests/ui/{shell-controls,detail-controls,export-scope,module-controls}.spec.ts \
  --workers=2 --timeout=18000 --retries=0 --reporter=line
npx --no-install playwright test tests/ui/graph-baseline.spec.ts \
  --grep 'keyboard selection and Inspect' --workers=1 --timeout=18000 --retries=0 --reporter=line
```

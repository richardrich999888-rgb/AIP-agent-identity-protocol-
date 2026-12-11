# Live controls from the gateway reader

11 December 2026. The browser exercised the built console at [540e6a0](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/commit/540e6a09994e413ce949946c91bf5d54dbe9e837) with the gateway reader at [78a1279](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/commit/78a1279e3acee8055ef32c359f2b572bcb495363). The Python environment fix is [8fc2835](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/commit/8fc2835cf4be770d905714e3d117a184090fe2d8). The retained file hashes identify the exact gateway scripts, Playwright harness and Worker entry point. [Raw outputs and SHA-256 manifest](qualification.zip) · [Hosted console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48741242706)

The full console run passed 32 native and adapter checks and 88 Playwright cases without skips, failures or retries. These include seven signed archive views and the supported or unavailable states on all 46 routes. Production npm audit reported zero vulnerabilities. Ruff and strict mypy passed on the two gateway scripts and on the eight integration tooling files. The pin tests passed 68 tests and 7 subtests. The 70-component CycloneDX file matched the retained digest.

The archive has 17 raw files. Its SHA-256 is `59d558078c3947a54507460a3e55c65203f3ef7f10d1c38fd7abceacb7919988`.

## What the operator can do

| Live route | Result on the local gateway fixture | Control exercised |
| --- | --- | --- |
| Analytics | 16 signed decisions, 3 allowed and 13 blocked | Filter by UTC date and clear the selection |
| Risk Analysis | 13 blocked requests across 4 named server and tool pairs | Select a recorded block reason |
| AI Adoption | 6 requests with authority references for 1 distinct agent | Filter by the agent identity |
| Audit Trails | 16 signed requests and 3 signed replies | Filter by phase and follow the decision ID |
| Integrations | 1 listed MCP server, 1 tool with findings | Inspect server tools, scan results and local guides |
| Settings | 1 active signed policy | Inspect the policy, authenticated role and group, then toggle the browser's command view |

These views cover the configured tenant's gateway records. The Settings date filter uses policy signing time. Activation is local to the gateway. The browser can read policy state and change local display preferences. Only the Decision Point enforces policy. The agent count requires both an ID and a signed authorization reference. Risk Analysis reports block events. Audit Trails covers gateway requests and replies. The reader computes the metrics across the filtered set before pagination. [Reader semantics and bounds](../../../../deploy/gateway/reader/README.md)

The paired run exercised 8 MCP calls. The gateway blocked 5 and the tool received 3. The evidence database also includes the fixture's other authorization and validation checks. Its 16 signed request decisions count the full retained set. The 19 audit records count requests and replies separately.

Each of the 13 gateway screens passed six record actions (open, metadata export, close, search, clear and CSV export). The 78 action checks are separate from the 26 refused operations (one unenrolled read and one write on each screen). Four chart filters and six related-record links passed. The reader rejected altered signatures. The aggregate counts and source rows appear in `paired-final.log`.

## Defects and prior results

| ID | Reproduction | Resolution |
| --- | --- | --- |
| I-D12 | The original gateway returned 404 for analytics. The original Worker sent the new views to the archive and lacked validation of report totals. See `reader-before.log` and `gateway-worker-before.tap`. | Six explicitly mapped reader projections check membership, signature and scope. Invalid or incomplete inputs fail closed. The eight targeted Worker checks passed. |
| I-D13 | The agent detail had no link to its decisions. An agent ID starting with a demo prefix also triggered demo-only handling. See `links-before-qualified.log`. | The links use exact filters and preserve the group and time window. A regression includes Unicode and encoded query delimiters. All six detail tests passed. |
| I-D14 | pip-audit reported 9 rows with 5 distinct advisory IDs on cryptography 46.0.6. The old setup could reuse a previously installed release. | The setup verifies cryptography 50.0.0 on both fresh and cached interpreters. The upgraded reader audit found zero advisories across five packages. See the two reader audit JSON files and `cache-upgrade.log`. |

## Reproduce

Use full Linux checkouts of the revisions above. Set CONSOLE_ROOT and BACKEND_ROOT to their absolute repository paths. The verifier accepts three operator-supplied native executables or builds the pinned sources with Rust 1.99.1. The native executable hashes are in `verify-final.log`. This local run used the native binaries built from d8ea36255d311b10b9b5b6e844336058622d45c6 and Chromium headless shell 159.0.8154.6.

```bash
app="$CONSOLE_ROOT/apps/vanian-console"
cd "$app"
npm run install:ci
npm audit --omit=dev --json
npx --no-install playwright install chromium
node --test --test-reporter=tap tests/live-controls.test.mjs
npm run verify:aip-console
cd "$BACKEND_ROOT"
deploy/gateway/demo.sh --console-test "$app"
```

With Ruff 0.14.8, mypy 1.18.2, pytest 9.0.3 and pip-audit 2.10.1, use the actual gateway Python interpreter as READER_PYTHON. The Python tooling results in the archive cover the original deployment tools at tree 561463dc413f889af968a98c39cc4b7bf4098242 and the new reader scripts with hashes recorded in `gateway-types.log`.

```bash
bash -n deploy/gateway/demo.sh
ruff check deploy/integration deploy/gateway/reader/reader.py deploy/gateway/demo/reader_check.py
mypy --strict deploy/integration/*.py
mypy --strict --python-executable "$READER_PYTHON" deploy/gateway/reader/reader.py deploy/gateway/demo/reader_check.py
pytest -q deploy/integration
pip-audit --path "$("$READER_PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')" --format json
python -I deploy/integration/sbom.py /tmp/upstreams.cdx.json
cmp /tmp/upstreams.cdx.json docs/integration/evidence/i0/upstreams.cdx.json
```

To reproduce the negative controls, copy the new `reader_check.py` into a clean checkout of 67d518b and run `deploy/gateway/demo.sh --check-reader`. Copy the new `tests/live-controls.test.mjs` and `tests/ui/detail-controls.spec.ts` into a fresh console checkout at 856b566, build it with `npm run build`, then run the focused Node command above and `npx playwright test tests/ui/detail-controls.spec.ts --grep 'live agent drill-down'`.

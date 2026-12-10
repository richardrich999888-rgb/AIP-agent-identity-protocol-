# I0 pin and checkout recheck

The source changes are in `b5b00ec82f72a17e719d62972a50f6af87c38c0d` (licence inventory) and `1a7466b143fcec65b4547f2fecaa10cff1558665` (source checkout). The paired console revision is `971fb77cdcb66abbef397c173d182b7117fa335f`.

## Licence evidence

The recheck read the licence files and the IndicLID README at each full upstream SHA. It matched 69 primary licence files, one README statement and three nested notices across 70 repositories. The source inventory contains 70 top-level components. Two Probo datasets and the Benthos code bundled in OpenMeter are scoped child components. Their notice digests and SPDX IDs are verified independently of their parents. The CycloneDX 1.6 inventory SHA-256 is `1465ba67ae6f1b2a7e63c03065bdaddea8f281dc125ae5f505ecf522cb547e3d`. The remote check reads licence evidence only. The production verifier also passed against all 70 actual pinned Git commits with zero problems. For 66 repositories the verifier used 69 licence-evidence blobs and empty working trees. The other four were fresh, path-restricted checkouts with 5,774 permitted blobs in total. The hosted pins job separately checked fresh and reused restricted trees.

From the backend root, use Python 3.12, Git with LFS, curl and the Python tool versions in the pinned-revision workflow. Use a temporary directory for generated output.

```bash
set -eu
audit_dir=$(mktemp -d)
evidence_dir=docs/integration/evidence/i0/recheck
python3 -I "$evidence_dir/verify_licence_files.py" . "$audit_dir/licence-files.json"
cmp "$audit_dir/licence-files.json" "$evidence_dir/licence-files.json"
python3 -I deploy/integration/sbom.py "$audit_dir/sbom.json"
cmp "$audit_dir/sbom.json" docs/integration/evidence/i0/upstreams.cdx.json
sha256sum "$audit_dir/sbom.json"
```

For the schema check, use the official [CycloneDX schemas at revision 55343ba](https://github.com/CycloneDX/specification/tree/55343ba19dee1785acf1ce9191540d5fd7b590db/schema). With Python jsonschema and referencing installed, run the command below with `SCHEMA_DIR` set to that checkout's `schema` directory. The offline validator reads `bom-1.6.schema.json`, `spdx.schema.json` and `jsf-0.82.schema.json`. It also verifies that an invalid child type is rejected.

```bash
python3 -I "$evidence_dir/check_schema.py" "$audit_dir/sbom.json" "$SCHEMA_DIR"
```

[Production verifier output](verify-pins.txt) · [Per-file hashes and results](licence-files.json) · [Schema output](sbom-schema.txt) · [Failed inventory regression](notice-before.txt) · [Passing pin suite](notice-after.txt)

## Checkout regression

The test creates a local Git/LFS remote containing a 22-byte synthetic object at a pinned commit. A later commit adds a marker file. With LFS enabled, the original checkout fetched the object and materialized the marker blob. The corrected checkout leaves the pointer in place and avoids the default-branch worktree. The test reuses a clean checkout with the remote offline, then checks refusal of a modified LFS path, a checkout-local cached object and a matching object in configured shared storage. The fixture verifies that refusal preserves the pre-existing bytes.

```bash
bash -n deploy/integration/clone_upstreams.sh
pytest -q deploy/integration/test_clone_lfs.py
ruff check deploy/integration
mypy --strict deploy/integration/*.py
pytest -q deploy/integration
```

The local suite passed 68 tests and seven subtests with zero failures or skips. Strict mypy checked eight source files. To reproduce the Python dependency audit, use the separate audit environment and `pip-audit --path` command in the [I0 workflow](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/blob/1a7466b143fcec65b4547f2fecaa10cff1558665/.github/workflows/vanian-integration-i0.yml). All 11 installed packages reported zero known vulnerabilities. This pass did not acquire or approve any model weights.

[Fresh checkout failure](lfs-before.txt) · [Reuse failure](lfs-reuse-before.txt) · [Passing checkout regression](lfs-after.txt) · [Local versions and counts](local-checks.txt) · [Dependency audit JSON](python-audit.json)

## Hosted qualification

GitHub tested the backend code at `1a7466b143fcec65b4547f2fecaa10cff1558665` with the console at `971fb77cdcb66abbef397c173d182b7117fa335f`. Repository Security and CI use GitHub's pull request checkout. The I0 source and paired-console jobs explicitly select the backend head.

| Check | Retained result |
| --- | --- |
| Python pins | Ruff and strict mypy passed. Pytest passed 68 tests and seven subtests. Pip-audit reported zero known vulnerabilities. [Pins job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48618143616/job/149408694407) |
| Built Worker | Typecheck, build and npm production audit passed. Eight real MCP calls produced five blocks and three tool executions. The seven screen row counts were 16 (Identity), 19 (Evidence), 1 (MCP Servers), 1 (AI Agents), 1 (Inventory), 2 (Policies) and 13 (Alerts). [Paired console job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48618143616/job/149408694019) |
| Console branch | 24 native and adapter tests and 16 Playwright tests passed at the paired console revision. Zero skips. [Console qualification](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48333492254/job/149405894809) |
| Trivy | The PR scan reproduced four HIGH findings in the archive (KSV-0009, KSV-0010, KSV-0118, KSV-0121), three in the current enabled render (KSV-0009, KSV-0010, KSV-0121), and zero in the collector-only render. I0 introduced zero images. The repository Security workflow failed. [Trivy report](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48618143581/job/149408694020) |
| Native Rust | Rustfmt and all-features Clippy passed. The cgroup workspace run passed 3,470 tests with 0 failed and 10 ignored across 310 binaries and 56 doctest targets. [Source job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48618143616/job/149408693362) |
| Rust supply chain | `cargo deny check` passed the PR policy. Independent cargo-audit 0.23.0 runs checked both exact lockfiles using RustSec database `b6bd079d7ce4` with an empty ignore list. Each run reported zero vulnerabilities and zero warnings. [Dependency job](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48618143349/job/149408692338) |

Run the repository gates from the backend root. Set `CONSOLE_ROOT` to the paired console's `apps/vanian-console` directory after building it. Use the [9 December reproduction guide](../QUALIFICATION.md) for native prerequisites and console setup.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
bash validation/ci/with_cgroup.sh cargo test --workspace --locked --no-fail-fast
cargo audit --json
cargo deny check
deploy/gateway/demo.sh --console-test "$CONSOLE_ROOT"
```

The [qualification archive](qualification.zip) contains the original hosted workspace, console and Trivy artifacts, both independent Rust audit JSON reports, and the commands and preparation script for the production Git licence verifier. Extract into an empty directory and run `sha256sum -c SHA256SUMS` from its root. To reproduce the Git verification, place the backend checkout at `aip-i0` there and run the shell commands in `i0-python-tools/git-evidence/commands.txt`.

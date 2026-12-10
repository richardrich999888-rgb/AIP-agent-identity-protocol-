# Reproduce the 9 December I0 qualification

The backend code revision is `b245ca669863df5a6aa73c757d2ba68a0f62bb41`. The console revision is `971fb77cdcb66abbef397c173d182b7117fa335f`. Check out each in its own directory. Run the backend commands from the backend root and the npm commands from the console's `apps/vanian-console` directory. The native workflow installs SoftHSM2 and uses cgroup v2 on Ubuntu 24.04. [Workflow at the tested revision](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/blob/b245ca669863df5a6aa73c757d2ba68a0f62bb41/.github/workflows/vanian-integration-i0.yml)

The 10–11 December recheck (IST) added three bundled licences to the source inventory. Its SBOM hash and commands are in the [recheck report](recheck/README.md). The hash and counts below describe the earlier revision.

## Pins, scope and SBOM

Use an empty destination for a clean checkout. The verifier reads the licence at each immutable commit. Testing reuse exercises the stricter check on an existing mixed-licence checkout.

```bash
set -eu
upstreams=$(mktemp -d)
bash deploy/integration/clone_upstreams.sh "$upstreams"
python3 -I deploy/integration/verify_pins.py "$upstreams"
for repo in meta-llama/PurpleLlama harshgupta2125/Indpy Agent-Threat-Rule/agent-threat-rules microsoft/agent-governance-toolkit; do
  python3 -I deploy/integration/scoped_checkout.py "$upstreams" "$repo"
done
python3 -I deploy/integration/sbom.py "$upstreams/reproduced.cdx.json"
cmp "$upstreams/reproduced.cdx.json" docs/integration/evidence/i0/upstreams.cdx.json
sha256sum "$upstreams/reproduced.cdx.json"
```

The SBOM SHA-256 is `054c65430df0ab2a96bd26ac6b63207f426f564a9dbecc9a971591ba09096896`. In the local recheck, four upstreams were freshly checked out inside their approved scopes. The other 66 were materialized with pinned licence evidence for the verifier. The earlier whole-stack clone run is recorded in pass 1.

## Native and Python gates

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
bash validation/ci/with_cgroup.sh cargo test --workspace --locked --no-fail-fast
cargo audit --json
cargo deny check
ruff check deploy/integration
mypy --strict deploy/integration/*.py
pytest -q deploy/integration
pip-audit --path "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
```

Run pip-audit from a separate environment against the pin tools' Python environment. The workflow pins the versions and records the installation commands. Run the Rust audit and deny commands separately at both revisions.

## Console and real traffic

```bash
npm run install:ci
npm audit --omit=dev --json
npm run typecheck
npm run build
npx --no-install playwright install --with-deps chromium
npm run verify:aip-console
```

From the backend root, set `CONSOLE_ROOT` to the absolute path to the console's `apps/vanian-console` directory.

```bash
deploy/gateway/demo.sh --console-test "$CONSOLE_ROOT"
```

The gateway log contains a signed synthetic receipt, seven verified screen row counts and the MCP call totals. The hosted console suite exercises its native fixture. Its 16 browser tests all passed. [Hosted console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48333492254/job/148408060517)

## Raw outputs

[Qualification archive](qualification.zip) includes the failing checkout and dependency reports, corrected results, Rust and Python checks, and the native and paired gateway outputs. Each archive member is listed in `SHA256SUMS`. The `trivy/` directory contains the original hosted reports for the inherited G-D7 failure. An auditor can check the byte hashes after extracting the archive in an empty directory.

```bash
sha256sum -c SHA256SUMS
```

Archive SHA-256 is `186280ec93cc315b5bd49a81d25c3cbcf89ff9742be37ea1c877b976f99b3df2`.

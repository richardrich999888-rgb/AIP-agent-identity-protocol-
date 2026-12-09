#!/usr/bin/env bash
# Reproduce the G-D7 comparison. Keep all reports, including failing scans.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?usage: scan_probe_profiles.sh NEW_OUTPUT_DIRECTORY}
mkdir -- "$out"
out=$(realpath "$out")
helm version --short | tee "$out/helm-version.txt"
trivy --version | tee "$out/trivy-version.txt"
chart=deploy/enterprise/kubernetes/chart
archive=validation/enterprise/results/HELM_20261028T103133Z/template-enabled.yaml
probe_digest=$(printf '%064d' 0)
collector_digest=${probe_digest//0/1}
args=(--set confirmSeparateAdministration=true --set collector.enabled=true
    --set-string "probe.image=registry.example.invalid/vanian/probe@sha256:$probe_digest"
    --set-string "collector.image=registry.example.invalid/vanian/collector@sha256:$collector_digest"
    --set-string probe.configMap=probe-environment-fixture
    --set-string collector.configMap=collector-environment-fixture
    --set-string collector.allowListConfigMap=approved-probes-fixture
    --set-string collector.passphraseSecret=collector-passphrase-fixture)
mkdir "$out"/{archive,enabled,collector-only}
cp "$archive" "$out/archive/render.yaml"
helm template vanian-runtime "$chart" "${args[@]}" --set probe.enabled=true >"$out/enabled/render.yaml"
helm template vanian-runtime "$chart" "${args[@]}" --set probe.enabled=false >"$out/collector-only/render.yaml"

cd "$out"
sha256sum */render.yaml > SHA256SUMS
grep -qx 'kind: DaemonSet' enabled/render.yaml
grep -qx 'kind: Deployment' enabled/render.yaml
grep -qx 'kind: Deployment' collector-only/render.yaml
if grep -qx 'kind: DaemonSet' collector-only/render.yaml; then
    echo "Unexpected DaemonSet in collector-only profile" >&2
    exit 1
fi
status=0
for profile in archive enabled collector-only; do
    rc=0
    # Use the release's embedded checks and isolate its cache from previous runs.
    trivy fs --cache-dir "$out/cache" --skip-check-update --offline-scan \
        --scanners secret,misconfig --severity CRITICAL,HIGH --exit-code 1 \
        --format sarif --output "$profile.sarif" "$profile" 2>"$profile.log" || rc=$?
    printf '%s %d\n' "$profile" "$rc" | tee -a exit-codes.txt
    if (( rc != 0 )); then status=1; fi
done
exit "$status"

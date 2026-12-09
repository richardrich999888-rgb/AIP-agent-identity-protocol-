#!/usr/bin/env bash
#
# two_host_acceptance.sh — the probe on the agent host, the collector on a
# DIFFERENT host, the evidence verified offline. (Sniffer Dog S2.)
#
# Run as root on the AGENT host (host A). Host B, the collector host, is
# driven over SSH. Nothing here simulates a second host: the run refuses to
# start unless the two hosts have different kernel boot ids and machine ids
# (containers on one kernel share a boot id), and the collector endpoint the
# probe dials is neither loopback nor an address of host A.
#
#   A (agent host):     aip-probe (holds NO evidence key) + a real workload
#   B (collector host): aip-collector; generates and keeps the ONLY evidence
#                       key, wrapped under a passphrase generated on B
#   A, afterwards:      aip-observe-verify, a separate process, given the
#                       fetched archives and B's PUBLIC key only; plus a
#                       negative control (one record deleted must be refused)
#
# Pass criteria (exit 0 only if all hold):
#   1. hosts distinct (boot_id, machine_id); endpoint remote to A
#   2. the collector binary on B is byte-identical to the one built on A
#   3. the probe connected over the confidential transport to B
#   4. B signed at least one health record after the workload ran
#   5. A holds no collector key or passphrase; B holds the wrapped key
#   6. offline: every attested batch and health record VERIFIED under B's
#      published key; the tampered copy NOT VERIFIED
#   7. the archive's bound processes carry A's boot id and never B's
#
# Usage (see deploy/pilot/TWO_HOST_ACCEPTANCE.md):
#   COLLECTOR_SSH=root@10.0.0.2 COLLECTOR_ENDPOINT=10.0.0.2:8443 \
#     deploy/pilot/two_host_acceptance.sh [outdir]
# Optional:
#   TWO_HOST_SSH   ssh command (default: ssh -o BatchMode=yes -o ConnectTimeout=10)
#   AIP_COLLECTOR_REQUIRE_SYNCED_CLOCK=0  passed to the collector (recorded);
#                  only for a lab whose clock nothing disciplines
#   WORKLOAD_ROUNDS  default 20
#   TWO_HOST_REHEARSAL_SAME_HOST=1  rehearse steps 2-7 when host B is NOT a
#                  different host: the distinctness and endpoint checks are
#                  recorded as failed, the output carries REHEARSAL_SAME_HOST,
#                  and the script exits 3, never 0. A rehearsal is a test of
#                  this script, never a two-host result.

set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT="${1:-$REPO/validation/two_host/results/$(date -u +%Y%m%dT%H%M%SZ)}"
SSH_CMD="${TWO_HOST_SSH:-ssh -o BatchMode=yes -o ConnectTimeout=10}"
ROUNDS="${WORKLOAD_ROUNDS:-20}"
CHECK="$HERE/two_host_check.py"
PROBE_ID=probe.two-host.acceptance
OBSERVER_ID=collector.two-host.acceptance

mkdir -p "$OUT" || exit 1
OUT=$(cd "$OUT" && pwd) || exit 1
W="$OUT/work"            # host A scratch: probe key only; never committed
mkdir -p "$W" && chmod 700 "$W"

say()  { printf '\n== %s\n' "$*" | tee -a "$OUT/transcript.txt"; }
ok()   { printf '  PASS %s\n' "$*" | tee -a "$OUT/transcript.txt"; }
info() { printf '       %s\n' "$*" | tee -a "$OUT/transcript.txt"; }
die()  { printf '  FAIL %s\n' "$*" | tee -a "$OUT/transcript.txt"; exit 1; }

: "${COLLECTOR_SSH:?set COLLECTOR_SSH=user@collector-host (see TWO_HOST_ACCEPTANCE.md)}"
: "${COLLECTOR_ENDPOINT:?set COLLECTOR_ENDPOINT=<collector-ip>:<port> as host A will dial it}"
PORT="${COLLECTOR_ENDPOINT##*:}"

# on_b <command...>: run a command on host B. `$SSH_CMD` is word-split on
# purpose (it is an operator-supplied command line); the remote command is
# one quoted argument.
on_b() { $SSH_CMD "$COLLECTOR_SSH" "$1"; }
# put_b <local> <remote>, get_b <remote> <local>: copy through the same channel.
put_b() { $SSH_CMD "$COLLECTOR_SSH" "cat > '$2'" < "$1"; }
get_b() { $SSH_CMD "$COLLECTOR_SSH" "cat '$1'" > "$2"; }

PROBE_PID=""
RB=""
cleanup() {
  [ -n "$PROBE_PID" ] && kill "$PROBE_PID" 2>/dev/null && wait "$PROBE_PID" 2>/dev/null
  PROBE_PID=""
  [ -n "$RB" ] && on_b "[ -f '$RB/collector.pid' ] && kill \$(cat '$RB/collector.pid') 2>/dev/null; true"
}
trap cleanup EXIT

# ── 1. Two hosts, or nothing ────────────────────────────────────────────────
say "1. Host distinctness (fails closed)"
python3 -I "$CHECK" facts > "$OUT/host_a.json" || die "cannot read host A facts"
on_b "python3 -I - facts" < "$CHECK" > "$OUT/host_b.json" \
  || die "cannot run on host B over SSH ($COLLECTOR_SSH); see TWO_HOST_ACCEPTANCE.md"
info "A: $(cat "$OUT/host_a.json")"
info "B: $(cat "$OUT/host_b.json")"
REHEARSAL=0
if [ "${TWO_HOST_REHEARSAL_SAME_HOST:-0}" = 1 ]; then
  REHEARSAL=1
  echo "This directory is a same-host rehearsal of two_host_acceptance.sh. It is NOT a two-host result." \
    > "$OUT/REHEARSAL_SAME_HOST"
fi
gate() { # <description> <check-output-file>: fail, or in a rehearsal record and continue
  if [ "$REHEARSAL" = 1 ]; then
    info "REHEARSAL: $1 not established: $(cat "$2")"
  else
    die "$1 not established: $(cat "$2")"
  fi
}
if python3 -I "$CHECK" distinct "$OUT/host_a.json" "$OUT/host_b.json" > "$OUT/check_distinct.json"; then
  ok "different kernel boot and machine id"
else
  gate "host distinctness" "$OUT/check_distinct.json"
fi
if python3 -I "$CHECK" endpoint "$COLLECTOR_ENDPOINT" "$OUT/host_a.json" > "$OUT/check_endpoint.json"; then
  ok "collector endpoint $COLLECTOR_ENDPOINT is neither loopback nor an address of host A"
else
  gate "a remote collector endpoint" "$OUT/check_endpoint.json"
fi

# ── Preconditions on A (the observed host) ──────────────────────────────────
say "Preconditions on host A"
[ "$(id -u)" -eq 0 ] || die "host A needs root (CAP_PERFMON + CAP_NET_ADMIN for the sensors)"
[ -r /sys/kernel/tracing/available_events ] || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null
[ -r /sys/kernel/tracing/available_events ] || die "tracefs unavailable on host A"
[ "$(uname -m)" = "$(on_b 'uname -m')" ] \
  || die "architectures differ; build aip-collector on host B instead (runbook)"
ok "root, tracefs, same architecture ($(uname -m))"

say "Build on host A"
( cd "$REPO" && cargo build -q --release -p aip-probe -p aip-collector -p aip-observe-verify ) \
  > "$OUT/build.log" 2>&1 || die "build failed; see build.log"
BIN="$REPO/target/release"
{
  echo "git_head=$(git -C "$REPO" rev-parse HEAD)"
  echo "git_dirty=$(git -C "$REPO" status --porcelain | wc -l)"
  for b in aip-probe aip-collector aip-observe-verify; do
    echo "${b}_sha256=$(sha256sum "$BIN/$b" | cut -d' ' -f1)"
  done
  echo "kernel_a=$(uname -r)"
  echo "kernel_b=$(on_b 'uname -r')"
  echo "require_synced_clock=${AIP_COLLECTOR_REQUIRE_SYNCED_CLOCK:-1}"
} > "$OUT/environment.txt"
ok "built at $(git -C "$REPO" rev-parse --short HEAD)"

# ── 2. Stage the collector on B ─────────────────────────────────────────────
say "2. Stage the collector on host B"
RB=$(on_b 'd=$(mktemp -d /tmp/aip-two-host.XXXXXX) && chmod 700 "$d" && mkdir "$d/state" && echo "$d"') \
  || die "cannot create a work directory on host B"
put_b "$BIN/aip-collector" "$RB/aip-collector" && on_b "chmod 700 '$RB/aip-collector'" \
  || die "cannot copy aip-collector to host B"
SUM_A=$(sha256sum "$BIN/aip-collector" | cut -d' ' -f1)
SUM_B=$(on_b "sha256sum '$RB/aip-collector'" | cut -d' ' -f1)
[ "$SUM_A" = "$SUM_B" ] || die "collector binary differs on B ($SUM_B) from A ($SUM_A)"
echo "collector_sha256_on_b=$SUM_B" >> "$OUT/environment.txt"
ok "aip-collector on B, sha256 $SUM_B (equal to A's build)"
# The passphrase is generated ON B and never crosses to A.
on_b "umask 077; head -c 32 /dev/urandom | base64 > '$RB/pass'" || die "cannot create the passphrase on B"
ok "passphrase generated on host B"

# ── The probe's transport key (A) and B's allow-list ────────────────────────
say "Probe transport key on A (not an evidence key)"
env AIP_PROBE_ID=$PROBE_ID AIP_PROBE_COLLECTOR_ENDPOINT="127.0.0.1:1" \
    AIP_PROBE_COLLECTOR_NOISE_PUBKEY="$(printf '0%.0s' $(seq 1 64))" \
    AIP_PROBE_KEY_PATH="$W/probe.key.json" AIP_PROBE_SENSORS=sched \
    timeout 4 "$BIN/aip-probe" > "$W/probe.keygen.log" 2>&1
[ -s "$W/probe.key.json" ] || die "probe did not generate a transport key"
PROBE_PUB=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['public_hex'])" "$W/probe.key.json")
printf '[{"probe_id":"%s","transport_pubkey_hex":"%s"}]\n' "$PROBE_ID" "$PROBE_PUB" > "$OUT/probes.json"
put_b "$OUT/probes.json" "$RB/probes.json" || die "cannot copy the allow-list to B"
ok "allow-list with probe key ${PROBE_PUB:0:16}... on B"

# ── 3. Start the collector on B, the probe on A ─────────────────────────────
say "3. Collector on B, probe on A"
# Braces: without them '&' backgrounds the whole 'cd && ...' list and the pid
# file is written in the SSH login directory, so cleanup could not stop it.
on_b "cd '$RB' && { env AIP_COLLECTOR_OBSERVER_ID=$OBSERVER_ID AIP_COLLECTOR_KEY_VERSION=1 \
  AIP_COLLECTOR_KEY_PATH='$RB/collector.key.wrapped' AIP_COLLECTOR_PASSPHRASE_FILE='$RB/pass' \
  AIP_COLLECTOR_STATE_DIR='$RB/state' AIP_COLLECTOR_LISTEN='0.0.0.0:$PORT' \
  AIP_COLLECTOR_PROBES_PATH='$RB/probes.json' AIP_COLLECTOR_NOISE_KEY_PATH='$RB/noise.key.json' \
  AIP_COLLECTOR_REQUIRE_SYNCED_CLOCK='${AIP_COLLECTOR_REQUIRE_SYNCED_CLOCK:-1}' \
  nohup ./aip-collector > collector.log 2>&1 < /dev/null & echo \$! > '$RB/collector.pid'; }" \
  || die "cannot start the collector on B"
NOISE_PUB=""
for _ in $(seq 1 60); do
  NOISE_PUB=$(on_b "cat '$RB/state/noise.pub' 2>/dev/null") && [ -n "$NOISE_PUB" ] && break
  sleep 0.5
done
[ -n "$NOISE_PUB" ] || { get_b "$RB/collector.log" "$OUT/collector.log"; die "collector on B did not start; see collector.log"; }
ok "collector up on B; noise static key ${NOISE_PUB:0:16}..."

env AIP_PROBE_ID=$PROBE_ID AIP_PROBE_COLLECTOR_ENDPOINT="$COLLECTOR_ENDPOINT" \
    AIP_PROBE_COLLECTOR_NOISE_PUBKEY="$NOISE_PUB" AIP_PROBE_KEY_PATH="$W/probe.key.json" \
    AIP_PROBE_SENSORS=sched,sockstate,socksend,connector AIP_PROBE_BATCH_INTERVAL_MS=1000 \
    "$BIN/aip-probe" > "$OUT/probe.log" 2>&1 &
PROBE_PID=$!
for _ in $(seq 1 20); do grep -q "connected" "$OUT/probe.log" && break; sleep 0.5; done
kill -0 "$PROBE_PID" 2>/dev/null || die "probe died; see probe.log"
grep -q "connected" "$OUT/probe.log" || die "probe never connected to $COLLECTOR_ENDPOINT; see probe.log"
ok "probe on A connected to the collector on B over the confidential transport"

# ── 4. Workload on A; a signed health record on B after it ──────────────────
say "4. Workload on host A"
health_count() { on_b "wc -l < '$RB/state/health.archive.jsonl' 2>/dev/null || echo 0"; }
BASE=$(health_count)
for _ in $(seq 1 "$ROUNDS"); do
  /bin/true; (exec /bin/date >/dev/null)
  python3 -I -c 'import socket
s=socket.socket(); s.settimeout(0.3)
try:
    s.connect(("127.0.0.1", 9)); s.send(b"x")
except OSError: pass
finally: s.close()' 2>/dev/null
  sleep 0.15
done
info "waiting for B's next signed health record (30 s timer)"
NEW=0
for _ in $(seq 1 90); do [ "$(health_count)" -gt "$BASE" ] && { NEW=1; break; }; sleep 1; done
[ "$NEW" -eq 1 ] || die "B signed no health record after the workload"
ok "B signed a health record after the workload"

# ── 5. Key custody ──────────────────────────────────────────────────────────
say "5. Key custody"
cleanup   # stop both daemons; archives are now stable
if find "$W" "$OUT" -name 'collector.key*' -o -name pass | grep -q .; then
  die "a collector key or passphrase exists on host A"
fi
on_b "[ -s '$RB/collector.key.wrapped' ]" || die "B holds no wrapped collector key"
ok "the only evidence key is on B (wrapped); A holds the probe's transport key only"

# ── 6. Offline verification on A from B's public material ───────────────────
say "6. Offline verification"
for f in attested.archive.jsonl health.archive.jsonl observer.pub noise.pub; do
  get_b "$RB/state/$f" "$OUT/$f" || die "cannot fetch $f from B"
done
get_b "$RB/collector.log" "$OUT/collector.log"
[ -s "$OUT/attested.archive.jsonl" ] || die "no attested batches"
"$BIN/aip-observe-verify" --observer-id $OBSERVER_ID --key-version 1 \
  --pubkey-file "$OUT/observer.pub" --batches "$OUT/attested.archive.jsonl" \
  --health "$OUT/health.archive.jsonl" > "$OUT/offline_verify.txt" 2>&1
[ $? -eq 0 ] && grep -q "^VERIFIED" "$OUT/offline_verify.txt" \
  || die "offline verification failed; see offline_verify.txt"
ok "every attested batch and health record VERIFIED under B's published key"
python3 -I - "$OUT/attested.archive.jsonl" "$W/tampered.jsonl" <<'PY' || die "cannot build the tampered copy"
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
if len(recs) < 2:
    sys.exit("need two attested batches")
del recs[len(recs) // 2]
with open(sys.argv[2], "w") as f:
    for r in recs:
        f.write(json.dumps(r) + "\n")
PY
"$BIN/aip-observe-verify" --observer-id $OBSERVER_ID --key-version 1 \
  --pubkey-file "$OUT/observer.pub" --batches "$W/tampered.jsonl" \
  > "$OUT/offline_verify_tampered.txt" 2>&1
[ $? -eq 1 ] && grep -q "^NOT VERIFIED" "$OUT/offline_verify_tampered.txt" \
  || die "negative control: a deleted record was not refused"
ok "negative control: one record deleted - NOT VERIFIED"

# ── 7. Observed on A, signed on B ───────────────────────────────────────────
say "7. Where the observations were made"
if python3 -I "$CHECK" archive "$OUT/attested.archive.jsonl" "$OUT/host_a.json" "$OUT/host_b.json" \
     > "$OUT/check_archive.json"; then
  ok "bound processes carry host A's boot id, never host B's"
else
  gate "observation on A only" "$OUT/check_archive.json"
fi

# ── Seal ────────────────────────────────────────────────────────────────────
rm -rf "$W"   # probe transport key and the tampered copy: never kept
# Final verdict lines go into the transcript before the seal, so the sealed
# transcript is complete and SHA256SUMS still verifies afterwards.
seal() { ( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS ); }
if [ "$REHEARSAL" = 1 ]; then
  say "REHEARSAL ONLY: every stage ran, but host B was not shown to be a different host"
  info "NOT a two-host result. Remove $RB on host B when done."
  seal
  printf '       sealed in %s (SHA256SUMS)\n' "$OUT"
  exit 3
fi
say "PASSED: collector on a different host; evidence verified offline"
info "Host B still holds $RB (wrapped key, state); remove it when done."
seal
printf '       sealed in %s (SHA256SUMS)\n' "$OUT"

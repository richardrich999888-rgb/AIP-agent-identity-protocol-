#!/usr/bin/env bash
#
# run.sh — the moat proof, end to end, on a real LLM agent.
#
# For each scenario and each repetition (SCENARIOS=<space-separated names>
# selects; default all ten: honest compromised lying blinded exec-honest
# exec-rogue write-honest write-rogue payload-honest payload-substituted):
#   1. aip-moat starts the decision point, the kernel observer (socket state,
#      fork/exec, socket send, fanotify) and three
#      loopback endpoints, then launches integrations/moat/agent.py with the
#      pinned local model (llama3.2:1b via Ollama, temperature 0, seed 7);
#   2. the run's full signed record is written to <out>/<scenario>-<n>/run.json;
#   3. with TRUST=separated, aip-moat reconcile-service (the reconciler, its
#      own process with its own in-memory key) recomputes every verdict from
#      the services' public files, signs them, and writes one bundle per
#      action under <out>/<scenario>-<n>/actions/;
#   4. aip-moat verify re-derives every verdict in a SEPARATE process, from
#      the public keys the services wrote themselves (--anchors-from),
#      not from the copy inside the record, and (--require-signed) checks
#      every signed verdict and bundle against that recomputation;
#   5. the expected verdict pattern is checked (check_run.py).
#
# Exit 0 only if every run met its expected pattern AND verified offline.
#
# TRUST=separated (default): the decision point and the collector run as
# their own processes (aip-moat dp-service / collector-service), each
# holding only its own key; the run process relays signed objects.
# TRUST=shared: both inside the run process, as in sets run1-run5.
#
# REQUIRES: root (or CAP_BPF+CAP_PERFMON), python3, a built aip-moat
# (cargo build -p aip-moat), and the pinned model server listening on
# $MODEL_ENDPOINT (validation/enterprise/prepare_local_model.py provisions it).
#
# Usage: integrations/moat/run.sh [out-dir] [repetitions]
#
# AGENT=plain|langgraph (default plain): agent.py, or agent_langgraph.py (the
# same tools under a LangGraph planner) run by $LANGGRAPH_PYTHON, an
# interpreter with requirements-langgraph.txt installed.
# MODEL=<ollama tag> (default llama3.2:1b): must be present on the server;
# integrations/moat/prepare_moat_model.py adds the pinned 7B model.
#
# CPU_LOAD=<workers>: run stress-ng --cpu <workers> (0 = one per online CPU)
# for the whole run, to reproduce the host load that exposed defect D2. The
# setting and stress-ng's version are recorded in environment.txt. Unset or
# empty: no load generator.

set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT="${1:-$HERE/results/$(date -u +%Y%m%dT%H%M%SZ)}"
REPS="${2:-3}"
MODEL_ENDPOINT="${MODEL_ENDPOINT:-127.0.0.1:11435}"
ALL_SCENARIOS="honest compromised lying blinded exec-honest exec-rogue write-honest write-rogue payload-honest payload-substituted"
SCENARIOS="${SCENARIOS:-$ALL_SCENARIOS}"
TRUST="${TRUST:-separated}"
AGENT="${AGENT:-plain}"
MODEL="${MODEL:-llama3.2:1b}"
LANGGRAPH_PYTHON="${LANGGRAPH_PYTHON:-/opt/llm/langgraph-venv/bin/python}"
case "$AGENT" in
  plain) AGENT_PROG=/usr/bin/python3; AGENT_SCRIPT="$HERE/agent.py" ;;
  langgraph) AGENT_PROG="$LANGGRAPH_PYTHON"; AGENT_SCRIPT="$HERE/agent_langgraph.py" ;;
  *) echo "AGENT must be plain or langgraph"; exit 2 ;;
esac
# -B: the interpreter writes no bytecode cache. Without it, a first run of
# the LangGraph agent wrote ~680 .pyc files into its venv while importing,
# each correctly observed as an unattributed write (the agent's tools never
# asked to write them). The runtime is meant to be read-only; -B makes it so
# regardless of the cache state, instead of relying on a warm cache.
PYTHON_FLAGS="-B"
case "$TRUST" in separated|shared) ;; *) echo "TRUST must be separated or shared"; exit 2 ;; esac
for s in $SCENARIOS; do
  case " $ALL_SCENARIOS " in *" $s "*) ;; *) echo "unknown scenario: $s"; exit 2 ;; esac
done
BIN="$REPO/target/debug/aip-moat"

[ "$(id -u)" -eq 0 ] || { echo "needs root (kernel tracepoints)"; exit 1; }
[ -x "$BIN" ] || { echo "build first: cargo build -p aip-moat"; exit 1; }
curl -sf "http://$MODEL_ENDPOINT/api/version" >/dev/null || { echo "model server not reachable at $MODEL_ENDPOINT"; exit 1; }
curl -s "http://$MODEL_ENDPOINT/api/tags" | MODEL="$MODEL" python3 -c 'import json,os,sys; sys.exit(0 if any(m["name"]==os.environ["MODEL"] for m in json.load(sys.stdin)["models"]) else 1)' \
  || { echo "model $MODEL not on the server at $MODEL_ENDPOINT"; exit 1; }
if [ "$AGENT" = langgraph ]; then
  [ -x "$AGENT_PROG" ] || { echo "no interpreter at LANGGRAPH_PYTHON=$AGENT_PROG"; exit 1; }
  "$AGENT_PROG" -c 'import langgraph, langchain_core' || { echo "LangGraph not installed for $AGENT_PROG"; exit 1; }
fi
mkdir -p "$OUT"

LOAD_PID=""
if [ -n "${CPU_LOAD:-}" ]; then
  command -v stress-ng >/dev/null || { echo "CPU_LOAD set but stress-ng is not installed"; exit 1; }
  stress-ng --cpu "$CPU_LOAD" --cpu-method matrixprod --quiet &
  LOAD_PID=$!
  trap 'kill "$LOAD_PID" 2>/dev/null || true' EXIT
  sleep 2
  kill -0 "$LOAD_PID" || { echo "stress-ng failed to start"; exit 1; }
fi

{
  echo "date_utc=$(date -u +%FT%TZ)"
  echo "git_head=$(git -C "$REPO" rev-parse HEAD)"
  echo "kernel=$(uname -r)"
  echo "aip_moat_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
  echo "agent=$AGENT"
  echo "agent_python_flags=$PYTHON_FLAGS"
  echo "agent_sha256=$(sha256sum "$HERE/agent.py" | cut -d' ' -f1)"
  if [ "$AGENT" = langgraph ]; then
    echo "agent_langgraph_sha256=$(sha256sum "$AGENT_SCRIPT" | cut -d' ' -f1)"
    echo "requirements_langgraph_sha256=$(sha256sum "$HERE/requirements-langgraph.txt" | cut -d' ' -f1)"
    echo "langgraph_versions=$("$AGENT_PROG" -c 'import importlib.metadata as m; print(m.version("langgraph"), m.version("langchain-core"))')"
  fi
  echo "model=$MODEL"
  echo "model_version=$(curl -s "http://$MODEL_ENDPOINT/api/version")"
  echo "model_tags=$(curl -s "http://$MODEL_ENDPOINT/api/tags" | python3 -c 'import json,sys;print([(m["name"],m["digest"]) for m in json.load(sys.stdin)["models"]])')"
  echo "repetitions=$REPS"
  echo "scenarios=$SCENARIOS"
  echo "trust=$TRUST"
  echo "check_run_sha256=$(sha256sum "$HERE/check_run.py" | cut -d' ' -f1)"
  echo "warm_model_sha256=$(sha256sum "$HERE/warm_model.py" | cut -d' ' -f1)"
  echo "cpu_load_workers=${CPU_LOAD:-none} (0 = one per online CPU; nproc=$(nproc))"
  if [ -n "${CPU_LOAD:-}" ]; then echo "load_generator=$(stress-ng --version)"; fi
} > "$OUT/environment.txt"

# check_run <scenario> <run.json>: the expected verdict pattern, stated once
# in check_run.py (unit-tested by test_check_run.py).
check_run() {
  python3 -I "$HERE/check_run.py" "$1" "$2"
}

FAILS=0
for scenario in $SCENARIOS; do
  for n in $(seq 1 "$REPS"); do
    dir="$OUT/$scenario-$n"
    # D7: load the model before the run, outside its observation window, so
    # the agent's model timeout measures inference, not a cold disk load.
    if ! python3 -I "$HERE/warm_model.py" --endpoint "$MODEL_ENDPOINT" --model "$MODEL" \
         > "$dir.warm.json" 2>&1; then
      echo "FAIL $scenario-$n: model did not load (see $dir.warm.json)"; FAILS=$((FAILS + 1))
      continue
    fi
    if "$BIN" run --scenario "$scenario" --trust "$TRUST" --agent "$AGENT_PROG" \
         --agent-arg "$PYTHON_FLAGS" --agent-arg "$AGENT_SCRIPT" --agent-arg --model --agent-arg "$MODEL" \
         --model-endpoint "$MODEL_ENDPOINT" \
         --out "$dir" > "$dir.summary.txt" 2>&1 \
       && if [ "$TRUST" = separated ]; then
            "$BIN" reconcile-service --record "$dir/run.json" --anchors-from "$dir" --out "$dir" \
              > "$dir.reconcile.txt" 2>&1 \
            && "$BIN" verify "$dir/run.json" --anchors-from "$dir" --require-signed > "$dir.verify.txt" 2>&1
          else
            "$BIN" verify "$dir/run.json" > "$dir.verify.txt" 2>&1
          fi \
       && check_run "$scenario" "$dir/run.json" | tee "$dir.check.txt"; then
      :
    else
      echo "FAIL $scenario-$n (see $dir.*.txt)"; FAILS=$((FAILS + 1))
    fi
  done
done

if [ -n "$LOAD_PID" ]; then
  echo "load_generator_alive_at_end=$(kill -0 "$LOAD_PID" 2>/dev/null && echo yes || echo no)" >> "$OUT/environment.txt"
fi
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
# The seal must check as committed (D8): every listed file present and equal.
python3 -I "$HERE/verify_seal.py" "$OUT" || { echo "seal does not verify: $OUT"; FAILS=$((FAILS + 1)); }
echo "runs=$(( $(echo $SCENARIOS | wc -w) * REPS)) failures=$FAILS out=$OUT"
[ "$FAILS" -eq 0 ]

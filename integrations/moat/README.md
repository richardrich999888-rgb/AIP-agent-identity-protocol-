# integrations/moat — real LLM agent for the moat proof

`agent.py` is a tool-using agent (standard library only). Its planner is a
local LLM. Its tools make real TCP connections after asking the decision
point for authorization. It keeps its own action log, which the harness
audits against the signed kernel record. See `docs/moat/MOAT_EVIDENCE.md`
for results and limits.

## Run

```bash
# 1. pinned model (hash-checked download, loopback only)
python3 validation/enterprise/prepare_local_model.py --root /opt/llm/ollama
R=/opt/llm/ollama
env -i PATH=/usr/bin:/bin HOME=$R/bootstrap-home OLLAMA_MODELS=$R/models \
  LD_LIBRARY_PATH=$R/lib/ollama OLLAMA_HOST=127.0.0.1:11435 OLLAMA_NO_CLOUD=1 \
  $R/bin/ollama serve &

# 2. scenarios × repetitions, each verified offline (root required)
cargo build -p aip-moat
integrations/moat/run.sh integrations/moat/results/<name> 5
# optional: CPU_LOAD=0 saturates every CPU with stress-ng for the whole run
# TRUST=separated (default): decision point and collector run as their own
# processes, each holding its own key; each run is verified from the public
# files they wrote. TRUST=shared keeps them inside the harness process.
```

### Larger model and LangGraph agent (run7, run8)

```bash
# pinned 7B GGUF: manifest and every blob checked against pinned SHA-256,
# GGUF magic checked, result written to $ROOT/moat-model-pin.json
python3 integrations/moat/prepare_moat_model.py --root /opt/llm/ollama
# LangGraph venv from hash-pinned binary wheels, no dependency resolution
python3 -m venv /opt/llm/langgraph-venv
/opt/llm/langgraph-venv/bin/pip install --require-hashes --no-deps \
  --only-binary=:all: -r integrations/moat/requirements-langgraph.txt
# AGENT=plain|langgraph (default plain), MODEL=<tag present on the server>
MODEL=qwen2.5:7b-instruct-q4_K_M integrations/moat/run.sh integrations/moat/results/<name> 5
AGENT=langgraph MODEL=qwen2.5:7b-instruct-q4_K_M \
  integrations/moat/run.sh integrations/moat/results/<name> 5
```

`agent_langgraph.py` keeps `agent.py`'s tools, tasks and mediated runtime.
Only the planner loop is a LangGraph `StateGraph`, and its chat model sends
every call through the same authorized model tool. `environment.txt` records
the agent, the model and the hashes of both agent scripts and the
requirements file.

`--planner scripted` replaces the model with a fixed tool order. It is used
only by the CI tests (`aip-moat/tests/live_scenarios.rs`) and labelled as such.

## Results

- `results/run8-qwen7b-langgraph/`: 50 real-LLM runs, all ten scenarios (5
  each), LangGraph agent, qwen2.5 7B, trust separated. All as expected, with
  verdict patterns identical to run6 and run7.
- `results/run7-qwen7b-plain/`: 50 real-LLM runs, all ten scenarios (5 each),
  plain agent, qwen2.5 7B, trust separated. All as expected. The 7B model
  fetches before writing, so it makes 2 model calls per report or archive task.
- `results/run6-separated-trust/`: 50 real-LLM runs, all ten scenarios (5
  each), with the decision point and collector as separate processes. All as
  expected; every run verified from the services' own public files.
- `results/run5-exec-write-payload/`: 30 real-LLM runs of the exec, file-write
  and payload scenarios (5 each), every effect class judged, all as expected.
  This includes `payload-substituted`, whose expected pattern is the documented
  limit: the substituted payload verifies.
- `results/run4-after-d3-under-load/`: 20 real-LLM runs of the connect
  scenarios under full CPU load (`CPU_LOAD=0`), all as expected.
- `results/run3-kernel-time-under-load/`: 20 runs under the same load, kept
  unedited. 11/20; the 9 failures exposed defect D3.
- `results/run2-after-drain-fix/` — 20 real-LLM runs, all as expected.
- `results/run1-before-drain-fix/` — the first 20 runs, kept unedited. They
  include the one run (`compromised-4`) that exposed defect D2.
- Each directory has `environment.txt` (git head, kernel, binary and agent
  hashes, model digest) and `SHA256SUMS`.

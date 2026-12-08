# run7: FAILED, stopped after the first run (defect D7)

Kept as produced (rule 3: defects are results). Not a verdict result.

- `honest-1`: `run failed: agent error: timed out`. The agent's first model
  call (agent.py `MODEL_TIMEOUT_S` = 300 s) included the cold load of the
  4.2 GiB model from disk on a cold page cache; no effect was attempted and
  no batch, verdict or bundle was produced. Observer not involved.
- `honest-2`: the harness was stopped by the operator during this run once
  honest-1 failed; its directory holds only the services' public files and
  an empty agent log. It has no result.
- No other scenario ran.

Fix: `integrations/moat/warm_model.py` (unit tests:
`test_warm_model.py`) loads the pinned model and requires it resident with
the pinned digest before every run, outside the observation window; run.sh
records each load in `<run>.warm.json`. The re-seal is a new run number.
See `docs/sniffer/LOOP_PROGRESS.md` (D7).

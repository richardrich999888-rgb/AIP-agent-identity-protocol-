"""Runs one named NPCI banking service function in a fresh process."""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path
source = Path(__file__).resolve().parent / "upstream/src/tau2/domains/indian_banking/service.py"
spec = importlib.util.spec_from_file_location("npci_pinned_banking_service",source)
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
name=sys.argv[1]
arg=json.loads(sys.argv[2])
assert name in ("get_card_details","block_card")
out=json.loads(getattr(service,name)(**arg))
print(json.dumps({"tool_pid":os.getpid(),"tool_ppid":os.getppid(),"completed_at_ns":time.time_ns(),"response":out}))

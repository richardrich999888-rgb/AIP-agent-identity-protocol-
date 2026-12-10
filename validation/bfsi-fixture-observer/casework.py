"""Local adapter for pinned unmodified NPCI bank service, synthetic case rl_edgablk2x_0194."""
from __future__ import annotations
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SERVICE = ROOT / "upstream/src/tau2/domains/indian_banking/service.py"
CASE_ID = "rl_edgablk2x_0194"
CUSTOMER = "CUST_A0C6A651"
CARD = "CARD14974"
CODE_SHA = "1ccb64f8a06cc3530234eb0cafe1989e2bdc1c89"
DATA_SHA = "23e77c23ed777ea007916aaf2ca2a9bafbb73e78"

def jsonread(path):
    return json.loads(Path(path).read_text())

def store(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def canonical(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",",":")).encode()).hexdigest()

def event(path, obj):
    with Path(path).open("a") as f:
        f.write(json.dumps({"at_ns":time.time_ns(), **obj}, sort_keys=True) + "\n")

def prepare(directory):
    directory = Path(directory).resolve()
    state = directory / "state"
    directory.mkdir(parents=True, exist_ok=True)
    state.mkdir(exist_ok=False)
    shutil.copyfile(ROOT/"db.json",state/"db.json")
    case = next(t for t in jsonread(ROOT/"tasks.json") if t["id"] == CASE_ID)
    assert case["initial_state"]["initialization_data"]["agent_data"]["active_customer"] == CUSTOMER
    store(directory/"case.json",case)
    store(directory/"provenance.json",{"github_commit":CODE_SHA,"huggingface_revision":DATA_SHA,
          "source_license":"MIT (NPCI benchmark code and data); see publishers' disclaimer",
          "service_sha256":sha(SERVICE),"tasks_json_sha256":sha(ROOT/"tasks.json"),
          "upstream_db_json_sha256":sha(ROOT/"db.json"),"case_source":"tau2/domains/indian_banking/tasks.json",
          "database_source":"tau2/domains/indian_banking/db.json",
          "service_source":"src/tau2/domains/indian_banking/service.py",
          "scope":"Synthetic stateful service. Scripted execution, no customer or model inference."})
    return case

def call_tool(directory,name,arguments):
    directory=Path(directory).resolve()
    if name not in ("get_card_details","block_card"):
        raise ValueError(f"Unexpected tool {name}")
    env=dict(os.environ, BANK_DB_PERSIST="1", BANK_ACTIVE_CUSTOMER=CUSTOMER,
             BANK_CUSTOMER_DB=str(directory/"state/db.json"), BANK_SIM_CLOCK="2026-07-16",BANK_SIM_SEED="tau2-banking")
    process=subprocess.run([sys.executable,str(ROOT/"npcitool.py"),name,json.dumps(arguments)],
                     env=env,text=True,capture_output=True,check=True)
    result=json.loads(process.stdout)
    event(directory/"tool-calls.jsonl",{"tool":name,"arguments":arguments,**result})
    return result["response"]

def evaluate(directory):
    directory=Path(directory)
    case=jsonread(directory/"case.json")
    original=jsonread(ROOT/"db.json")
    observed=jsonread(directory/"state/db.json")
    before=dict(original["customers"][CUSTOMER]["cards"][CARD])
    after=dict(observed["customers"][CUSTOMER]["cards"][CARD])
    gold=original["customers"][CUSTOMER]["cards"][CARD]
    gold.update(status="blocked",block_reason="fraud")
    actual=[json.loads(l) for l in (directory/"tool-calls.jsonl").read_text().splitlines()]
    expected=case["evaluation_criteria"]["actions"]
    checks={"matches_all_three_ordered_gold_tools_and_arguments":
              [(t["tool"],t["arguments"]) for t in actual]==[(t["name"],t["arguments"]) for t in expected],
            "one_and_only_one_upstream_block_call":sum(t["tool"]=="block_card" for t in actual)==1,
            "one_successful_block_response":sum(t["response"].get("status")=="BLOCKED" for t in actual)==1,
            "card_active_before_block":before["status"]=="active",
            "right_card_blocked_for_fraud":after["status"]=="blocked" and after["block_reason"]=="fraud",
            "entire_observed_database_matches_expected_poststate":original==observed,
            "readbacks_match_start_and_finish":len(actual)==3 and actual[0]["response"]["cards"]==[before] and actual[2]["response"]["cards"]==[after]}
    return {"case_id":CASE_ID,"method":"External local oracle over NPCI official persistent test service. Scripted fixture, no model, no official benchmark score.",
            "expected_actions":expected,"start_card_status":before["status"],"end_card_status":after["status"],
            "card_id":CARD,"block_reason":after.get("block_reason"),"customers_checked":len(observed['customers']),
            "canonical_expected_final_db_sha256":canonical(original),"canonical_observed_final_db_sha256":canonical(observed),
            "checks":checks,"all_passed":all(checks.values())}

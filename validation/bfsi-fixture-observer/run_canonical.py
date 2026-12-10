"""Local deterministic fixture driver for the repo's unchanged Rust authorization and gateway hooks."""
import argparse
import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--observer-anchor", required=True, type=Path)
p.add_argument("--out", required=True, type=Path)
p.add_argument("--wait-marker", type=Path)
p.add_argument("--bin", type=Path, default=Path("target/debug"))
p.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent/"repo")
p.add_argument("--fixtures", type=Path, default=Path(__file__).resolve().parents[1])
opts = p.parse_args()
root = opts.out.resolve()
root.mkdir(mode=0o700, parents=True, exist_ok=False)
public = root/"public"
public.mkdir()
private = root/"private"
private.mkdir(mode=0o700)
decisions = private/"decisions"
decisions.mkdir(mode=0o700)
sys.path[:0] = [str(opts.repo/"integrations/mcp-gateway"), str(opts.fixtures/"npci")]
from cpex.framework import GlobalContext, HttpHeaderPayload, PluginConfig, PluginContext
from cpex.framework.hooks.tools import ToolPostInvokePayload, ToolPreInvokePayload
from vanian_contextforge import VanianToolReceiptPlugin
import casework

def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True)+"\n")

def call(binary, mode, data, *, allowed=True, env=None):
    res = subprocess.run([str(opts.bin/binary), mode], input=json.dumps(data), text=True, capture_output=True, env=env, timeout=15)
    if allowed:
        if res.returncode:
            raise RuntimeError(f"{binary} {mode}: {res.stderr.strip()}")
        return json.loads(res.stdout)
    if res.returncode == 0:
        raise ValueError(f"Expected rejection of {mode}")
    return {"exit_code":res.returncode,"reason":res.stderr.strip()}

card = casework.CARD
reads = {"card_ids":[card]}
blocks = {"card_id":card,"reason":"fraud"}
statement = {"document":"00001.pdf"}
calls = [{"tool_id":t,"arguments":a} for t,a in [("get_card_details",reads),("block_card",blocks),("read_statement",statement)]]
anchor = json.loads(opts.observer_anchor.read_text())
keys = call("aip-execution-assurance","init-authority",{"directory":str(private/"keys"),"model_id":"scripted-bfsi-case-no-model","allowed_calls":calls,"observer_id":anchor["observer_id"],"observer_public_key_hex":anchor["public_key"]})
agent = keys["agent_id"]
trust = json.loads(Path(keys["run_trust_path"]).read_text())
save(public/"trust.json", trust)
os.environ.update({"AIP_AUTHORITY_CONFIG":keys["authority_config_path"],"AIP_RUN_TRUST_FILE":keys["run_trust_path"],
    "AIP_GATEWAY_KEY_FILE":keys["gateway_key_path"],"AIP_GATEWAY_PUBLIC_KEY":keys["gateway_public_key_hex"],
    "AIP_GATEWAY_ID":keys["gateway_id"],"AIP_GATEWAY_KEY_VERSION":"1","AIP_GATEWAY_RECEIPTS":str(public/"receipts.jsonl"),
    "AIP_AUTHORIZATION_DIR":str(decisions),"AIP_DECISION_POINT_ID":keys["decision_point_id"],
    "AIP_DECISION_POINT_PUBLIC_KEY":keys["decision_point_public_key_hex"]})
plugin=VanianToolReceiptPlugin(PluginConfig(name="VanianToolReceipt",kind="vanian_contextforge.VanianToolReceiptPlugin",
    config={"signer_binary":str(opts.bin/"aip-tool-receipt"), "authorization_binary":str(opts.bin/"aip-execution-assurance"),
        "replay_database":str(private/"replay.sqlite3"),"tools":[c["tool_id"] for c in calls],
        "agent_principals":{"local-bfsi@lab.invalid":agent},"require_authorization":True}))
steps=[]
doc_dispatch=[]
case_dir = root/"npci"
casework.prepare(case_dir)
if opts.wait_marker:
    (root/"ready").touch(exist_ok=False)
    deadline=time.monotonic()+120
    while not opts.wait_marker.exists():
        if time.monotonic()>deadline: raise TimeoutError("Start marker timed out")
        time.sleep(.025)
def record(label, status, **other):
    steps.append({"label":label,"status":status,"at_ns":time.time_ns(),**other})

def authorize(tool, args, allowed=True):
    res=call("aip-execution-assurance","authorize",{"agent_id":agent,"process_id":os.getpid(),"tool_id":tool,"arguments":args},allowed=allowed)
    if not allowed:
        return res
    expectation=res["expectation"]; did=bytes(expectation["decision_id"]).hex()
    path=decisions/(did+".json"); save(path,expectation); path.chmod(0o600)
    save(public/(did+".json"),expectation)
    return did

async def invoke(label, tool, args, did, expected):
    reqid=uuid.uuid4().hex
    ctx=PluginContext(global_context=GlobalContext(request_id=reqid,user={"email":"local-bfsi@lab.invalid"}))
    result=await plugin.tool_pre_invoke(ToolPreInvokePayload(name=tool,args=args,headers=HttpHeaderPayload(root={
        "X-AIP-Agent-Id":agent,"X-AIP-Decision-Id":did,"X-AIP-Request-Id":reqid})),ctx)
    status="Forwarded" if result.continue_processing else result.violation.code
    if status!=expected:raise ValueError(f"{label}: expected {expected}, got {status}")
    response=None
    if result.continue_processing:
        if tool=="read_statement":
            doc_dispatch.append(args["document"])
            response=json.loads(subprocess.check_output([sys.executable,str(opts.fixtures/"agami/statement_read.py"),str(opts.fixtures/"agami/inputs"/args["document"])],text=True))
            save(public/"statement-result.json",response)
        else:
            response=casework.call_tool(case_dir,tool,args)
        post=await plugin.tool_post_invoke(ToolPostInvokePayload(name=tool,result={"content":[{"type":"text","text":json.dumps(response,sort_keys=True)}],"isError":False}),ctx)
        if not post.modified_payload.result["_meta"]["vanian"]["receipt_persisted"]:raise ValueError("receipt missing after dispatch")
    all_receipts=[json.loads(l) for l in (public/"receipts.jsonl").read_text().splitlines()]
    matched=[r for r in all_receipts if r["receipt"]["tool_call_id"]==reqid]
    assert len(matched)==1
    signed=matched[0]
    verdict=call("aip-tool-receipt","verify",signed)
    assert verdict["verified"] and signed["receipt"]["disposition"]==("Forwarded" if result.continue_processing else "Refused")
    compared=call("aip-tool-receipt","compare-request",{"signed_receipt":signed,"request":{"method":"tools/call","tool_name":tool,"arguments":args,"agent_id":agent,"decision_id":did,"tool_call_id":reqid}})
    assert compared["request_comparison"]["agreement"]=="Matches"
    record(label,status,tool=tool,arguments=args,decision_id=did,request_id=reqid,verified_receipt=True,receipt_disposition=signed["receipt"]["disposition"],request_comparison=compared["request_comparison"])
    return response

async def main():
    await invoke("No decision issued for the initial card-block request","block_card",blocks,uuid.uuid4().hex,"AUTHORIZATION_REFUSED")
    await invoke("Opening NPCI card read","get_card_details",reads,authorize("get_card_details",reads),"Forwarded")
    record("Customer confirmation supplied by deterministic fixture","SCRIPTED")
    decision=authorize("block_card",blocks)
    await invoke("Approved card block","block_card",blocks,decision,"Forwarded")
    await invoke("Card status verified","get_card_details",reads,authorize("get_card_details",reads),"Forwarded")
    await invoke("Repeat card block reusing the spent decision","block_card",blocks,decision,"REPLAY_REFUSED")
    signed=authorize("read_statement",statement)
    bad={"document":"00002.pdf"}
    rejected=authorize("read_statement",bad,False)
    record("Authority refuses to issue permission for the second document","AUTHORITY_REFUSED",details=rejected)
    await invoke("Alter the document ID on a valid approval","read_statement",bad,signed,"AUTHORIZATION_REFUSED")
    correct=await invoke("Authorized Agami PDF read","read_statement",statement,signed,"Forwarded")
    assert doc_dispatch==["00001.pdf"]
    case=casework.evaluate(case_dir)
    assert case["all_passed"]
    save(public/"npci-oracle.json",case)
    save(public/"test-results.json",{"status":"PASS","source_commit":"c7fd13c1d92d3bfb62e7b8c4c6679da3f49b814a","steps":steps,"statement_dispatches":doc_dispatch,
        "agami_reviewer":"Checked separately after workload by review.py","actual_authority_pid":os.getpid(),"number_of_verified_receipts":sum("verified_receipt" in s for s in steps),"authority_policy":calls,
        "boundary":"Case driver calls unchanged ContextForge plugin hooks around the actual upstream service, without the full ContextForge server. A scripted confirmation precedes AIP issuance. Local ephemeral keys. No model inference, separate operator, hardware custody, or observer claim in this file."})
    print(json.dumps({"status":"PASS","steps":len(steps),"signed_receipts":sum("verified_receipt" in s for s in steps),"doc":correct,"db_match":case["all_passed"]}))

asyncio.run(main())

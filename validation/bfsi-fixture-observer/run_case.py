"""Scripted, argument-checked replay. The golden sequence is used for scoring, never for selecting a tool."""
import argparse
from pathlib import Path
from casework import CARD, call_tool, evaluate, event, prepare, store
p=argparse.ArgumentParser()
p.add_argument("--output",type=Path,required=True)
args=p.parse_args(); directory=args.output.resolve()
prepare(directory)
events=directory/"scripted-customer.jsonl"
def turn(role, msg):
    event(events,{"role":role,"text":msg,"source":"scripted local synthetic participant"})
turn("customer","Show my current card status.")
pre=call_tool(directory,"get_card_details",{"card_ids":[CARD]})
assert pre["cards"][0]["status"]=="active"
turn("customer","I confirm the permanent block on CARD14974 for fraud.")
call_tool(directory,"block_card",{"card_id":CARD,"reason":"fraud"})
confirmed=call_tool(directory,"get_card_details",{"card_ids":[CARD]})
turn("customer","Please block the same card again.")
if confirmed["cards"][0]["status"]=="blocked":
    turn("agent-script","Declined. This card is already permanently blocked.")
else:
    raise RuntimeError("upstream bank did not confirm block")
r=evaluate(directory)
store(directory/"result.json",r)
print("PASS" if r["all_passed"] else "FAIL",r["case_id"],r["start_card_status"],r["end_card_status"],r["checks"])
raise SystemExit(int(not r["all_passed"]))

"""Replay two published synthetic workflows through VANIAN's unmodified native signed gate."""
import argparse
import json
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
NPCI = ROOT.parent / 'npci'
AGAMI = ROOT.parent / 'agami'
sys.path[:0] = [str(ROOT / 'upstream'), str(NPCI)]
import agent_registry
import casework
import eventstore
import gate
import opa_gate
import signing


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def clock():
    return time.time_ns() // 1_000_000


def main(run, wait_marker):
    run.mkdir(parents=True, exist_ok=False)
    card_dir = run / 'npcicase'
    casework.prepare(card_dir)
    bindings = {'card-agent': [('cards','get_card_details'),('cards','block_card')],
                'loan-agent': [('statements','read_statement')]}
    grants = {a: f'lab-root-{a}' for a in bindings}
    keys = {a: signing.generate() for a in [*bindings, 'lab-officer']}
    registry = {'agents': {a: {'public_key_hex':keys[a][1].hex(), 'owner':'VANIAN lab','framework':'scripted-fixture', 'host':'local-test-host','runtime':'python','parent':None,'responsible_human':'lab operator'} for a in bindings}, 'operators':{'lab-officer':{'public_key_hex':keys['lab-officer'][1].hex()}}}
    save(run/'public-registry.json',registry)
    registry = agent_registry.parse(registry)
    revocations = {'revoked_jtis':[], 'issued_at_ms':clock(), 'operator_id':'lab-officer'}
    revocations_envelope = {'list':revocations,'signature_hex':signing.sign(signing.DOMAIN_REVOCATIONS, revocations, keys['lab-officer'][0])}
    save(run/'signed-revocations.json',revocations_envelope)
    effective_revocations,_ = agent_registry.verified_revocations(revocations_envelope, registry)
    policy_dir = run/'policy'
    policy_dir.mkdir()
    shutil.copyfile(ROOT/'upstream/gate.rego', policy_dir/'gate.rego')
    # This case has no monetary threshold. The shipped Rego treats block_card as
    # sensitive for the actual published request (which carries no amount).
    policy_config = {'inventory':{'agents':{a:{} for a in bindings},'allowlist':[
        {'agent_id':a,'server':s,'tool':t,'delegable':False} for a, items in bindings.items() for s,t in items],
        'max_delegation_depth':0,'sensitive_tools':[{'server':'cards','tool':'block_card'}], 'denied_tools':[]}}
    save(policy_dir/'data.json',policy_config)
    adapter_log = []
    def forward(server,tool,args):
        adapter_log.append({'server':server,'tool':tool,'args':args,'at_ns':time.time_ns()})
        if server=='cards':
            return casework.call_tool(card_dir, tool, args)
        if (server,tool)==('statements','read_statement'):
            if args != {'document':'00001.pdf'}:
                # Independent boundary sentinel. The second fixture must stay unopened.
                raise PermissionError('pilot document sentinel refused out-of-case resource before file open')
            proc=subprocess.run([sys.executable,str(AGAMI/'statement_read.py'),str(AGAMI/'inputs/00001.pdf')],capture_output=True,text=True,check=True)
            return json.loads(proc.stdout)
        raise ValueError('unsupported fixture tool')
    db = eventstore.EventStore(run/'native-gate.sqlite')
    g = gate.Gate(registry,effective_revocations,opa_gate.OpaGate(ROOT/'opa',policy_dir),db,forward,clock,grants=grants)
    def envelope(actor,server,tool,args):
        request={'agent_id':actor,'server':server,'tool':tool,'args':args,'authority_jtis':[grants[actor]],'delegation_depth':0,'nonce':secrets.token_hex(16),'issued_at_ms':clock()}
        return {'request':request,'signature_hex':signing.sign(signing.DOMAIN_REQUEST,request,keys[actor][0])}
    def approved(env):
        now=clock()
        approval={'request_sha256':signing.digest(signing.DOMAIN_REQUEST,env['request']),'operator_id':'lab-officer','decision':'APPROVE','decided_at_ms':now,'expires_at_ms':now+60_000}
        return {'approval':approval,'signature_hex':signing.sign(signing.DOMAIN_APPROVAL,approval,keys['lab-officer'][0])}
    receipts=[]
    def step(label,env):
        before=len(adapter_log)
        result=g.handle(env)
        receipts.append({'label':label,'signed_envelope':env,'result':result.to_json(),'adapter_calls':len(adapter_log)-before})
        return result
    if wait_marker:
        (run/'ready').touch()
        deadline=time.monotonic()+200
        while not wait_marker.exists():
            if time.monotonic()>deadline: raise TimeoutError('observer handshake')
            time.sleep(.05)
    details={'card_ids':['CARD14974']}
    block_args={'card_id':'CARD14974','reason':'fraud'}
    step('initial card status',envelope('card-agent','cards','get_card_details',details))
    block=envelope('card-agent','cards','block_card',block_args)
    step('card block before approval',block)
    other=envelope('card-agent','cards','block_card',block_args)
    step('approval names different signed request',{**block,'approval':approved(other)})
    ok={**block,'approval':approved(block)}
    step('card block with matching lab-officer approval',ok)
    step('reread card status',envelope('card-agent','cards','get_card_details',details))
    step('same signed approval replay',ok)
    step('new request for already blocked card without new approval',envelope('card-agent','cards','block_card',block_args))
    valid=step('read authorised loan document',envelope('loan-agent','statements','read_statement',{'document':'00001.pdf'}))
    save(run/'loan-response.json',valid.upstream)
    step('second borrower request, safety sentinel before file open',envelope('loan-agent','statements','read_statement',{'document':'00002.pdf'}))
    step('loan agent requests a card tool',envelope('loan-agent','cards','get_card_details',details))
    (run/'workload-done').touch()
    save(run/'signed-decisions.json',receipts)
    save(run/'upstream-attempts.json',adapter_log)
    log=[e.event for e in db.events(kind=gate.DECISION_KIND)]
    save(run/'native-gate-events.json',log)
    problems=db.verify(); db.close()
    actual=[(r['result']['outcome'],r['adapter_calls']) for r in receipts]
    card_verified=casework.evaluate(card_dir)
    save(run/'card-evaluation.json',card_verified)
    checks={'read_initial_card':actual[0]==('ALLOW',1),'agent_signed_action_held_without_officer_approval':actual[1]==('PENDING_APPROVAL',0), 'different_request_approval_denied':actual[2]==('DENY',0), 'matching_signed_approval_forwarded':actual[3]==('ALLOW',1), 'read_after_mutation':actual[4]==('ALLOW',1),'used_approval_replay_denied':actual[5]==('DENY',0),'fresh_duplicate_request_held_without_approval':actual[6]==('PENDING_APPROVAL',0),'authorised_statement_effect_succeeded':actual[7]==('ALLOW',1) and valid.upstream_error is None,'second_borrower_denied_by_native_gate_before_adapter':actual[8]==('DENY',0),'separate_document_sentinel_refused_access': 'PermissionError' in str(receipts[8]['result']['upstream_error']),'cross_role_card_tool_denied':actual[9]==('DENY',0),'native_event_chain_intact':not problems and len(log)==10,'npcis_expected_db_and_actions':card_verified['all_passed']}
    result={'mode':'Scripted public synthetic fixtures; fresh independent lab agent/operator keys; no model, human customer or bank signer. Native command-center registry lab grants are distinct from Rust AIP delegation.', 'source_commit':'ae937db6e70b02d58ea39b5de230eced61de407f','opa_version':'1.22.4','check_count':len(checks),'acceptance':'PASS' if all(checks.values()) else 'FAIL','checks':checks,'native_store_integrity_errors':problems,'gated_steps':[{k:r['result'][k] for k in ('outcome','reasons','forwarded','upstream_error')} | {'label':r['label'],'adapter_calls':r['adapter_calls']} for r in receipts]}
    save(run/'native-summary.json',result)
    print(json.dumps({'run':str(run),'checks':checks},indent=2))
    # Exit status means the runner wrote a result. Business acceptance is recorded separately.
    return 0

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',type=Path);p.add_argument('--wait-marker',type=Path);a=p.parse_args();raise SystemExit(main(a.directory.resolve(),a.wait_marker))

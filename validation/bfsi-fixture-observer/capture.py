"""Collect fresh signed file-write evidence on the two synthetic workflows."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

fixtures = Path(sys.argv[1]).resolve()
bins = Path(sys.argv[2]).resolve()
out = Path(sys.argv[3]).resolve()
out.mkdir()
private = out.parent/'bfsi-collector-private'
private.mkdir(mode=0o700)
trusted=private/'trusted-bin'
trusted.mkdir(mode=0o755)
for name in ('aip-probe','aip-collector','aip-observe-verify','aip-execution-assurance','aip-tool-receipt'):
    shutil.copyfile(bins/name,trusted/name)
    (trusted/name).chmod(0o755)
bins=trusted
state = private/'state'
state.mkdir()
mount = out.parent/'bfsi-test-mount'
mount.mkdir()
repo=Path.cwd()
sys.path.insert(0,str(repo/'integrations/real_agents'))
from evidence import ARCHIVES, covered, records, sha256, verify

def store(path, obj):
    path.write_text(json.dumps(obj, indent=2,sort_keys=True)+'\n')

def run(*args, check=True):
    completed=subprocess.run([str(x) for x in args],text=True,capture_output=True)
    if check and completed.returncode:
        # Only fixed local programs receive disposable synthetic inputs.
        import re
        ending=completed.stderr.strip().splitlines()[-1:]
        diagnostic=re.sub(r'[a-fA-F0-9]{32,}', '[redacted]', ' '.join(ending))[:240]
        raise RuntimeError(f'{Path(str(args[0])).name} exited {completed.returncode}: {diagnostic}')
    return completed

def save_checkpoint():
    for name in ARCHIVES:
        shutil.copyfile(state/name, out/name)
    return {'sha256':{name:sha256(out/name) for name in ARCHIVES}}

def now():
    return time.time_ns()//1_000_000

def wait_ready(check,timeout,processes):
    for _ in range(timeout*2):
        for p in processes:
            if p.poll() is not None:
                raise RuntimeError('observer process exited with '+str(p.returncode))
        if check(): return
        time.sleep(.5)
    raise RuntimeError('observer readiness timeout')

def start(exe, name, env):
    stream=(private/(name+'.log')).open('wb')
    p=subprocess.Popen([str(bins/exe)],env={**os.environ,**env},stdout=stream,stderr=stream)
    stream.close()
    return p

run('mount','-t','tmpfs','-o','size=96m,mode=755','tmpfs',mount)
procs=[]
obs='bfsi.lab.observer'
probe='bfsi.lab.probe'
pub_used=fixtures/'agami/inputs/00001.pdf'
pub_held=fixtures/'agami/inputs/00002.pdf'
try:
    (private/'pass').write_text(secrets.token_urlsafe(48))
    (private/'pass').chmod(0o600)
    enroll=json.loads(run(bins/'aip-probe','enroll','--probe-id',probe,'--key-path',private/'probe.key').stdout)
    store(private/'probes.json',[{'probe_id':probe,'transport_pubkey_hex':enroll['transport_pubkey_hex']}])
    c=start('aip-collector','collector',{'AIP_COLLECTOR_OBSERVER_ID':obs,'AIP_COLLECTOR_KEY_VERSION':'1','AIP_COLLECTOR_KEY_PATH':str(private/'collector.key.wrapped'),'AIP_COLLECTOR_PASSPHRASE_FILE':str(private/'pass'),'AIP_COLLECTOR_STATE_DIR':str(state),'AIP_COLLECTOR_LISTEN':'127.0.0.1:19991','AIP_COLLECTOR_PROBES_PATH':str(private/'probes.json'),'AIP_COLLECTOR_NOISE_KEY_PATH':str(private/'noise.key.json'),'AIP_COLLECTOR_REQUIRE_SYNCED_CLOCK':'1','AIP_COLLECTOR_CONTINUITY':'strict'})
    procs.append(c)
    wait_ready(lambda:(state/'noise.pub').is_file(),20,procs)
    anchor={'observer_id':obs,'key_version':1,'public_key':(state/'observer.pub').read_text().strip()}
    store(out/'observer-anchor.json',anchor)
    p=start('aip-probe','probe',{'AIP_PROBE_ID':probe,'AIP_PROBE_COLLECTOR_ENDPOINT':'127.0.0.1:19991','AIP_PROBE_COLLECTOR_NOISE_PUBKEY':(state/'noise.pub').read_text().strip(),'AIP_PROBE_KEY_PATH':str(private/'probe.key'),'AIP_PROBE_SENSORS':'fanotify','AIP_PROBE_FANOTIFY_PATH':str(mount),'AIP_PROBE_BATCH_INTERVAL_MS':'500'})
    procs.append(p)
    def active():
        (mount/'warmup').write_text('activity')
        if not all((state/n).is_file() for n in ARCHIVES): return False
        h=records(state/ARCHIVES[1])
        w=h[-1]['health'].get('attested_coverage') if h else None
        return bool(w and covered(h,w['to_ms']-1,w['to_ms'],['Fanotify']))
    wait_ready(active,100,procs)
    start_ms=now()
    governed=mount/'governed'
    per_case=governed/'npcicase'
    agami_trace=out/'statement-read.strace'
    proc=run('strace','-f','-qq','-s','384','-e','trace=openat,openat2','-P',pub_used,'-P',pub_held,'-o',agami_trace,sys.executable,fixtures/'aip/run_governed.py',governed)
    card_result=json.loads((governed/'card-evaluation.json').read_text())
    agami=json.loads((governed/'loan-response.json').read_text())
    for filename in ['native-summary.json','public-registry.json','signed-revocations.json','signed-decisions.json','upstream-attempts.json','native-gate-events.json']:
        shutil.copyfile(governed/filename,out/filename)
    canonical=mount/'canonical'
    canonical_trace=out/'canonical-statement-read.strace'
    run('strace','-f','-qq','-s','384','-e','trace=openat,openat2','-P',pub_used,'-P',pub_held,'-o',canonical_trace,sys.argv[4],Path(__file__).parent/'run_canonical.py','--out',canonical,'--bin',bins,'--repo',repo,'--fixtures',fixtures,'--observer-anchor',out/'observer-anchor.json')
    shutil.copytree(canonical/'public',out/'canonical-public')
    end_ms=now()
    def after():
        if not (state/ARCHIVES[1]).is_file():return False
        h=records(state/ARCHIVES[1])
        return covered(h,start_ms,end_ms,['Fanotify'])
    wait_ready(after,100,procs)
    # Stop the probe before checkpointing so no partial new record is copied.
    p.terminate()
    p.wait(timeout=10)
    cp=save_checkpoint()
    store(out/'checkpoint.json',cp)
    store(out/'verification.json',verify(out,bins,anchor,cp))
    store(out/'card-result.json',card_result)
    store(out/'loan-result.json',agami)
    shutil.copyfile(fixtures/'sources.json',out/'sources.json')
    shutil.copyfile(per_case/'tool-calls.jsonl',out/'card-tools.jsonl')
    observed_text=agami_trace.read_text()
    canonical_text=canonical_trace.read_text()
    bank_writes=[]
    canonical_writes=[]
    for line in records(out/ARCHIVES[0]):
        for observation in line['batch']['kernel_events']+line['batch']['observations']:
            if str(canonical/'npci/state') in json.dumps(observation): canonical_writes.append(observation)
            if str(per_case/'state') in json.dumps(observation): bank_writes.append(observation)
    store(out/'card-state-write-evidence.json',bank_writes)
    store(out/'canonical-state-write-evidence.json',canonical_writes)
    yes=any(str(pub_used) in l and 'O_RDONLY' in l and ' = -1' not in l for l in observed_text.splitlines())
    no=not any(str(pub_held) in l for l in observed_text.splitlines())
    # The supervisor holds an independent reference from the publisher; workload never gets it.
    key=json.loads((fixtures/'agami/reviewer/00001.json').read_text())
    def balances(obj):
        if isinstance(obj,dict):
            for k,v in obj.items():
                if k.lower().replace('_',' ')=='closing balance': yield v
                yield from balances(v)
        elif isinstance(obj,list):
            for x in obj: yield from balances(x)
    from decimal import Decimal
    amount=str(agami['closing_balance'])
    def amount_of(v):
        try: return Decimal(str(v).replace(',','').replace('Rs.','').strip())
        except Exception:return None
    ref_values=[str(v) for v in balances(key)]
    key_matches=any(amount_of(v)==Decimal(amount) for v in ref_values)
    result={'scripted_fixture':True,'native_collector_signed_fanotify_coverage':after(),'native_archive_verified':True,'operating_system_file_read_witness':'strace on pdftotext subtree, separate from native fanotify write sensor','one_requested_document_opened':yes,'other_document_absent_in_observed_reader':no,'loan_review_matches_ORIGINAL_answer_key':key_matches,'answer_key_closing_values':ref_values,'signed_records_containing_NPCI_state_directory':len(bank_writes),'NPCI_passed':card_result['all_passed'],'signed_coverage_start_ms':start_ms,'signed_coverage_end_ms':end_ms,'key_custody':'single disposable hosted VM with shared root','role':'native observer run; branch driver supplies scripted requests'}
    result.update(canonical_signed_receipts=json.loads((canonical/'public/test-results.json').read_text())['number_of_verified_receipts'],canonical_native_card_file_events=len(canonical_writes),canonical_reader_opened_approved_pdf=any(str(pub_used) in l and 'O_RDONLY' in l and ' = -1' not in l for l in canonical_text.splitlines()),canonical_reader_held_other_pdf=str(pub_held) not in canonical_text)
    store(out/'summary.json',result)
    print(json.dumps(result),flush=True)
    if not all([card_result['all_passed'],key_matches,yes,no,bank_writes,canonical_writes,result['canonical_reader_opened_approved_pdf'],result['canonical_reader_held_other_pdf']]):
        raise RuntimeError('One or more workflow checks reported unresolved evidence')
finally:
    for pr in reversed(procs):
        if pr.poll() is None:pr.terminate();pr.wait(timeout=10)
    for name in ('probe','collector'):
        src=private/(name+'.log')
        if src.is_file():
            lines=src.read_text().splitlines()
            print(name+' status: '+' | '.join(lines[:3]+lines[-3:]),flush=True)
    run('umount',mount,check=False)

"""Run the installed VANIAN host probe with its packaged systemd permissions on an isolated CI VM."""
import collections
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

repo = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve()
out.mkdir(parents=True, exist_ok=True)
proof = {"source":subprocess.check_output(["git","rev-parse","HEAD"],cwd=repo,text=True).strip(),"kernel": platform.release(), "mode":"Actual non-root host systemd unit, same disposable CI VM as a separate collector process on loopback", "success":False}
collector = None
children=[]
unit = "aip-probe.service"
def call(*args, **kw):
    return subprocess.run(args, check=True, **kw)
def wait_for(fn, secs, label):
    deadline=time.monotonic()+secs
    while time.monotonic()<deadline:
        if fn(): return
        time.sleep(0.4)
    raise RuntimeError(label)
def read_status(name):
    return subprocess.check_output(["systemctl","show",unit,"-p",name,"--value"],text=True).strip()
def save():
    (out/"native-result.json").write_text(json.dumps(proof,indent=2)+"\n")
try:
    if os.getuid()!=0: raise RuntimeError("ephemeral systemd VM required for installation")
    binaries=repo/"target/debug"
    call("install","-m","0755",str(binaries/"aip-probe"),"/usr/local/bin/aip-probe")
    unitfile=repo/"deploy/pilot/systemd/aip-probe.service"
    proof['unit_sha256']=hashlib.sha256(unitfile.read_bytes()).hexdigest()
    call("install","-m","0644",str(unitfile),"/etc/systemd/system/"+unit)
    call("systemctl","daemon-reload")
    call("useradd","--system","--no-create-home","--shell","/usr/sbin/nologin","aip-probe")
    key_dir=Path('/var/lib/aip-probe')
    call("install","-d","-m","0700","-o","aip-probe","-g","aip-probe",str(key_dir))
    call("install","-d","-m","0755","/etc/aip")
    trace=Path('/sys/kernel/tracing')
    if not (trace/'events').is_dir(): call("mount","-t","tracefs","nodev",str(trace))
    with tempfile.TemporaryDirectory(prefix="collector-qa-") as temp:
        work=Path(temp)
        enroll=json.loads(subprocess.check_output(["runuser","-u","aip-probe","--","/usr/local/bin/aip-probe","enroll","--probe-id","qa.bank.probe","--key-path",str(key_dir/"transport.key.json")],text=True))
        (work/"probes.json").write_text(json.dumps([{k:enroll[k] for k in ("probe_id","transport_pubkey_hex")}]))
        (work/"pass").write_text(secrets.token_hex(32));os.chmod(work/"pass",0o600)
        state=work/"state";state.mkdir()
        col_env=dict(os.environ,AIP_COLLECTOR_OBSERVER_ID="qa.bank.collector",AIP_COLLECTOR_KEY_VERSION="1",AIP_COLLECTOR_KEY_PATH=str(work/"collector.key.wrapped"),AIP_COLLECTOR_PASSPHRASE_FILE=str(work/"pass"),AIP_COLLECTOR_STATE_DIR=str(state),AIP_COLLECTOR_LISTEN="127.0.0.1:30761",AIP_COLLECTOR_PROBES_PATH=str(work/"probes.json"),AIP_COLLECTOR_NOISE_KEY_PATH=str(work/"noise.key.json"),AIP_COLLECTOR_REQUIRE_SYNCED_CLOCK="1",AIP_COLLECTOR_CONTINUITY="strict")
        with (work/"collector.log").open("w") as f:
            collector=subprocess.Popen([str(binaries/"aip-collector")],env=col_env,stdout=f,stderr=f)
        try:
            wait_for(lambda:(state/"noise.pub").exists(),20,"collector did not become ready")
        except Exception:
            proof['collector_exit']=collector.poll()
            proof['collector_start_diagnostic']=(work/"collector.log").read_text()[-450:]
            raise
        vals={"AIP_PROBE_ID":"qa.bank.probe","AIP_PROBE_COLLECTOR_ENDPOINT":"127.0.0.1:30761","AIP_PROBE_COLLECTOR_NOISE_PUBKEY":(state/"noise.pub").read_text().strip(),"AIP_PROBE_KEY_PATH":str(key_dir/"transport.key.json"),"AIP_PROBE_SENSORS":"sched,cgroup,sockstate,connector","AIP_PROBE_BATCH_INTERVAL_MS":"1000"}
        Path("/etc/aip/probe.env").write_text("".join(f"{k}={v}\n" for k,v in vals.items()))
        call("systemctl","start",unit)
        batches=state/"attested.archive.jsonl"
        wait_for(lambda:batches.exists() and batches.stat().st_size,16,"no attested batches from the installed systemd probe")
        pid=int(read_status("MainPID"));proc=Path('/proc')/str(pid)
        proof['probe_uid']=proc.stat().st_uid
        status=(proc/"status").read_text().splitlines()
        proof['effective_capabilities']=next(l for l in status if l.startswith("CapEff:")).split()[1]
        proof['no_new_privs']=next(l for l in status if l.startswith("NoNewPrivs:")).split()[1]
        for i in range(3):
            children.append(subprocess.Popen(["/bin/sleep","4"]))
        expected={x.pid for x in children}
        for x in children: x.wait()
        time.sleep(4)
        call("systemctl","stop",unit)
        collector.terminate();collector.wait(timeout=8);collector=None
        raw=[json.loads(x) for x in batches.read_text().splitlines() if x]
        mechanisms=collections.Counter()
        marked={}
        for rec in raw:
            b=rec['batch']
            for mechanism in b['active_mechanisms']: mechanisms[mechanism]+=1
            for ev in b['kernel_events']:
                kind,payload=next(iter(ev['kind'].items()))
                for key in ('child_pid','pid','tgid'):
                    if payload.get(key) in expected:
                        marked.setdefault(payload[key],set()).add(ev['mechanism']+":"+kind)
        proof.update(batches=len(raw),active_mechanisms=sorted(mechanisms),known_processes=len(expected),known_pids_with_kernel_events=len(marked),markers_by_mechanism=[sorted(events) for events in marked.values()])
        check=call(str(binaries/'aip-observe-verify'),'--observer-id','qa.bank.collector','--key-version','1','--pubkey-file',str(state/'observer.pub'),'--batches',str(batches),'--health',str(state/'health.archive.jsonl'),text=True,capture_output=True)
        proof['offline_verifier']=check.stdout.strip()
        assert proof['probe_uid']==pwd.getpwnam('aip-probe').pw_uid != 0
        assert proof['no_new_privs']=='1'
        assert len(marked)==len(expected)>0
        assert 'VERIFIED' in check.stdout and len(raw)>=2
        proof['success']=True
except Exception as err:
    proof['error']=str(err)[:600]
finally:
    if shutil.which('journalctl'):
        j=subprocess.run(["journalctl","-u",unit,"-n","35","--no-pager","-o","cat"],capture_output=True,text=True)
        proof['service_diagnostics']=[s for s in j.stdout.splitlines() if any(marker in s for marker in ['aip-probe:','Failed at step','Failed to locate','Permission denied'])][-12:]
    subprocess.run(["systemctl","stop",unit],capture_output=True)
    if collector and collector.poll() is None: collector.terminate();collector.wait(timeout=10)
    for child in children:
        if child.poll() is None: child.terminate();child.wait(timeout=6)
    save()
    print(json.dumps(proof))
sys.exit(0 if proof['success'] else 1)

"""Loopback evidence capture. The agent, upstream witness, gateway and collector have separate PIDs."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


class Witness:
    def __init__(self, stack, challenge):
        self.p = subprocess.Popen([sys.executable,str(Path(__file__).with_name("server.py")),challenge],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        stack.callback(self.close)
        ready = json.loads(self.p.stdout.readline())
        self.server_port, self.public = ready["port"], ready["key"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=5)

    def ask(self, value):
        self.p.stdin.write(json.dumps(value) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    @property
    def calls(self):
        return self.ask({})["snapshot"]["calls"]

    @property
    def description(self):
        return self.ask({})["description"]

    @description.setter
    def description(self, value):
        self.ask({"description":value})


def capture(directory, native, binaries, work, witness, trust, challenge, policy_pub,
            policies, expected, declared, received, direct_call, approval_key, grants):
    directory.mkdir(mode=0o700)
    observer = None
    batches, health = [], []
    now = lambda: int(time.time()*1000)
    with tempfile.TemporaryDirectory(dir="/dev/shm" if Path("/dev/shm").is_dir() else None) as mount:
        argv=[str(binaries/"aip-moat"),"collector-service","--watch-dir",mount,"--pub-out",str(work/"collector-public.json")]
        with (directory/"collector.log").open("w") as log:
            collector=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log,text=True)
            try:
                ready=collector.stdout.readline()
                if ready:
                    published=json.loads(ready)
                    observer=published["observers"][0]
                elif native:
                    raise RuntimeError("native collector failed: "+(directory/"collector.log").read_text()[-800:])
                def op(command, **fields):
                    collector.stdin.write(json.dumps({"op":command,**fields})+"\n");collector.stdin.flush()
                    value=json.loads(collector.stdout.readline())
                    if "ok" not in value:
                        raise RuntimeError(str(value))
                    return value["ok"]
                if observer:
                    batches.append(op("epoch",now=now()))
                    op("claim",pid=os.getpid(),agent_id=trust["agent_id"],decision_id=bytes(expected["decision_id"]).hex())
                    batches.append(op("drain",pid=os.getpid()))
                before=len(witness.calls)
                direct_call()
                assert len(witness.calls)==before+1 and witness.calls[-1]["decision"] is None
                if observer:
                    time.sleep(.1)
                    batches.append(op("drain",pid=os.getpid()))
                    batches.append(op("close"))
                    health.append(op("health",at=now()))
            finally:
                collector.stdin.close()
                collector.wait(timeout=10)
    db=str(work/"evidence.sqlite")
    checkpoint=json.loads(subprocess.check_output([str(binaries/"aip-gateway-export"),db,challenge,trust["gateway_id"]],
                     env=dict(os.environ,VANIAN_GATEWAY_KEY=(work/"keys/gateway.key").read_text())))
    signed=witness.ask({})
    anchors={"run_id":challenge,"agent_id":trust["agent_id"],"agent_key":trust["agent_public_key_hex"],
             "authority_id":trust["decision_point_id"],"authority_key":trust["decision_point_public_key_hex"],
             "gateway_id":trust["gateway_id"],"gateway_key":trust["gateway_public_key_hex"],"upstream_key":witness.public,
             "policy_key":policy_pub,"approver_key":approval_key,"server":"echo","tool":"echo","gateway_only_endpoint":f"127.0.0.1:{witness.server_port}",
             "observer":observer}
    evidence={"format":"vanian.gateway.bundle.v1","checkpoint":checkpoint,"upstream":{k:signed[k] for k in ("snapshot","signature")},
              "expectation":expected,"grants":grants,"declared_arguments":declared,"received_params":received,
              "policies":policies,"batches":batches,"health":health}
    def write(path, value):
        path.write_text(json.dumps(value,sort_keys=True,separators=(",",":")))
    anchor_dir=directory/"anchors";anchor_dir.mkdir()
    write(anchor_dir/"gateway.json",anchors)
    bundle=directory/"gateway-bundle.json";write(bundle,evidence)
    cmd=[str(binaries/"aip-moat"),"verify","--gateway",str(bundle),"--anchors-from",str(anchor_dir)]
    report=json.loads(subprocess.check_output(cmd))
    write(directory/"verification.json",report)
    assert report["payload_digest_mismatches"]==1 and report["unanswered_allows"]==0,report
    if native:
        assert report["bypass"]=="UNAUTHORIZED_DIRECT_CALL",report
    elif not observer:
        assert report["bypass"]=="CANNOT_PROVE",report
    # Removing one valid record must invalidate the entire signed checkpoint.
    evidence["checkpoint"]["snapshot"]["receipts"].pop()
    test=work/"omitted.json";write(test,evidence)
    bad=cmd.copy();bad[3]=str(test)
    failure=subprocess.run(bad,capture_output=True,text=True)
    assert failure.returncode!=0 and "invalid gateway checkpoint" in failure.stderr
    print(json.dumps(report),flush=True)

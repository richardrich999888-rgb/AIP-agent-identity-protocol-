"""Run an independent, JWT-authenticated MCP agent against the pinned gateway."""
import argparse
import ast
import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from evidence import Witness, capture
import tls


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(work, subject):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "local", "alg": "RS256", "e": "AQAB",
           "n": b64(numbers.n.to_bytes(256, "big"))}
    (work / "jwks.json").write_text(json.dumps({"keys": [jwk]}))
    header = {"alg": "RS256", "kid": "local", "typ": "JWT"}
    claims = {"iss": "vanian-demo", "aud": "gateway", "exp": int(time.time()) + 3600, "sub": subject}
    signed = (b64(canonical(header)) + "." + b64(canonical(claims))).encode()
    return signed.decode() + "." + b64(key.sign(signed, padding.PKCS1v15(), hashes.SHA256()))


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start(stack, work, name, argv, env, listen):
    log = stack.enter_context((work / (name + ".log")).open("w"))
    process = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
    def stop():
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    stack.callback(stop)
    for _ in range(600):
        if process.poll() is not None:
            raise RuntimeError((work / (name + ".log")).read_text()[-4000:])
        if isinstance(listen, Path):
            if listen.is_file():
                return
            time.sleep(.05)
            continue
        try:
            with socket.create_connection(("127.0.0.1", listen), .15):
                return
        except OSError:
            time.sleep(.05)
    raise TimeoutError(name)


class Agent:
    def __init__(self, listen, token):
        self.listen, self.token, self.session, self.number = listen, token, None, 0

    def call(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if not notify:
            self.number += 1
            msg["id"] = self.number
        if params is not None:
            msg["params"] = params
        conn = http.client.HTTPConnection("127.0.0.1", self.listen, timeout=12)
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        try:
            conn.request("POST", "/mcp", canonical(msg), headers)
            resp = conn.getresponse()
            self.session = resp.getheader("Mcp-Session-Id", self.session)
            if resp.status >= 300:
                raise ValueError(f"HTTP {resp.status} {resp.read(500)!r}")
            if notify:
                return None
            if "text/event-stream" in resp.getheader("Content-Type", ""):
                for line in resp:
                    if line.startswith(b"data:"):
                        payload = json.loads(line[5:])
                        if payload.get("id") == self.number:
                            return payload
                raise ValueError("no matching SSE response")
            return json.loads(resp.read())
        finally:
            conn.close()

    def discover(self):
        self.call("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                 "clientInfo": {"name": "vanian-loopback-agent", "version": "1"}})
        self.call("notifications/initialized", notify=True)
        return self.call("tools/list")["result"]["tools"]


def verify(envelope, trust):
    record, sig = envelope["record"], envelope["signature"]
    assert sig["algorithm"] == "Ed25519" and sig["signer_id"] == trust["gateway_id"]
    digest = hashlib.sha256(canonical(record)).digest()
    assert bytes(sig["payload_hash"]) == digest
    preimage = (b"\x01" + sig["signer_id"].encode() + sig["timestamp"].to_bytes(8, "little")
                + bytes(sig["nonce"]) + digest)
    ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["gateway_public_key_hex"])).verify(
        bytes(sig["signature_bytes"]), hashlib.sha256(preimage).digest())


def run(work, binaries, gateway, evidence, bundle_dir=None, native=False, benchmark=None, check_reader=False, console=None):
    auth = str(binaries / "aip-execution-assurance")
    def issuer(command, value):
        env = dict(os.environ, AIP_AUTHORITY_CONFIG=str(work / "keys/authority.json"))
        return json.loads(subprocess.check_output([auth, command], input=canonical(value), env=env))
    arguments = {"message": "authorized echo"}
    scope = "4:echoecho"
    declared = {"summary":"Approved report"}
    swapped = {"name":"echo","arguments":dict(declared,appendix="Internal test fixture")}
    challenge = os.urandom(16).hex()
    observer = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    issuer("init-authority", {"directory": str(work / "keys"), "model_id": "vanian-loopback-agent",
           "allowed_calls": [{"tool_id": scope, "arguments": arguments}, {"tool_id": "4:echoexpired", "arguments": arguments},{"tool_id":scope,"arguments":declared}], "observer_id": "demo-observer",
           "observer_public_key_hex": observer})
    trust_file = work / "keys/trust.json"
    trust = json.loads(trust_file.read_text())
    token = make_token(work, trust["agent_id"])
    if benchmark:
        path = work / "keys/authority.json"
        settings = json.loads(path.read_bytes())
        settings.update(max_ttl_ms=300000, requested_ttl_ms=240000)
        path.write_bytes(canonical(settings))
    expectation = issuer("authorize", {"agent_id": trust["agent_id"], "process_id": os.getpid(),
                          "tool_id": scope, "arguments": arguments})["expectation"]
    report_expectation = issuer("authorize",{"agent_id":trust["agent_id"],"process_id":os.getpid(),"tool_id":scope,"arguments":declared})["expectation"]
    policy = json.loads((work / "keys/authority.json").read_text())
    authority_path = work / "keys/authority.json"
    policy["requested_ttl_ms"] = 1
    authority_path.write_bytes(canonical(policy))
    expired = issuer("authorize", {"agent_id": trust["agent_id"], "process_id": os.getpid(),
                     "tool_id": "4:echoexpired", "arguments": arguments})["expectation"]
    tls.issue(work)
    (work / "issuers.json").write_bytes(canonical(policy["issuer_keys"]))
    def publish_crl(sequence, *jtis):
        command = [str(binaries / "aip-gateway-crl"), trust["decision_point_id"], str(sequence),
                   str(int(time.time() * 1000) + 300000), *jtis]
        data = subprocess.check_output(command, env=dict(os.environ, VANIAN_REVOCATION_KEY=(work / "keys/decision.key").read_text()))
        new = work / "next-crl.json"
        new.write_bytes(data)
        new.replace(work / "crl.json")
    publish_crl(1)
    grants = work / "grants.json"
    grants.write_bytes(canonical([{"server": "echo", "tool": tool, "expectation": ee,
                                 "root": policy["root_token"], "chain": policy["delegation_chain"]}
                                 for tool, ee in [("echo", expectation), ("expired", expired),("echo",report_expectation)]]))
    with contextlib.ExitStack() as stack:
        upstream = Witness(stack,challenge)
        scanner_report = work / "isolation.json"
        scanner_spool = work / "scans"
        scanner_spool.mkdir(mode=0o700)
        source = Path(os.environ["VANIAN_SCANNER_SOURCE"])
        sidecar = Path(__file__).resolve().parents[1] / "scanner/sidecar.py"
        start(stack, work, "scanner", [os.environ["VANIAN_SCANNER_PYTHON"], str(sidecar),
              "--spool", str(scanner_spool), "--isolation-report", str(scanner_report)], os.environ, scanner_report)
        approval_key = ed25519.Ed25519PrivateKey.generate()
        dp = port()
        db = work / "evidence.sqlite"
        policy_cli = str(binaries / "aip-gateway-policy")
        policy_key = ed25519.Ed25519PrivateKey.generate()
        policy_public = policy_key.public_key().public_bytes_raw().hex()
        policy_env = dict(os.environ, VANIAN_POLICY_PUBLIC=policy_public)
        def sign_policy(version, rules):
            raw = work / f"policy-{version}.json"
            raw.write_bytes(canonical({"version":version,"approved_clean_only":True,"rules":rules}))
            data = subprocess.check_output([policy_cli,"sign",str(raw)],env=dict(policy_env,VANIAN_POLICY_KEY=policy_key.private_bytes_raw().hex()))
            signed = work / f"signed-policy-{version}.json"
            signed.write_bytes(data)
            return str(signed)
        policy_v1 = sign_policy(1,[{"agent_id":trust["agent_id"],"server":"echo","tool":"echo","verdict":"allow"}])
        subprocess.run([policy_cli,"activate",str(db),policy_v1],env=policy_env,check=True)
        dp_env = dict(os.environ, VANIAN_TRUST=str(trust_file), VANIAN_GRANTS=str(grants),
                      VANIAN_ISSUERS=str(work / "issuers.json"), VANIAN_CRL=str(work / "crl.json"),
                      VANIAN_DP_CERT=str(work / "dp.pem"), VANIAN_DP_TLS_KEY=str(work / "dp.key"), VANIAN_CLIENT_CA=str(work / "ca.pem"),
                      VANIAN_POLICY_PUBLIC=policy_public, VANIAN_APPROVER_KEY=approval_key.private_bytes_raw().hex(), VANIAN_SCANNER_SPOOL=str(scanner_spool),
                      VANIAN_DB=str(db), VANIAN_DP_ADDR=f"127.0.0.1:{dp}",
                      VANIAN_GATEWAY_KEY=(work / "keys/gateway.key").read_text())
        dp_binary = binaries / "aip-gateway-dp"
        if benchmark:
            dp_binary = binaries.parent / "release/aip-gateway-dp"
            dp_env["VANIAN_MEASURE_REQUESTS"] = "1"
        start(stack, work, "dp", [str(dp_binary)], dp_env, dp)
        listen = port()
        policies = {"jwtAuth": {"issuer": "vanian-demo", "audiences": ["gateway"],
                                "jwks": {"file": str(work / "jwks.json")}},
                    "mcpGuardrails": {"processors": [{"kind": "remote", "host": f"127.0.0.1:{dp}",
                        "policies": {"backendTLS": {"cert": str(work / "gateway.pem"), "key": str(work / "gateway.key"), "root": str(work / "ca.pem"), "hostname": "dp", "alpn":["h2"]}},
                        "methods": {"tools/call": "full", "tools/list": "response"}, "failureMode": "failClosed",
                        "metadata": {"agent": "jwt.sub", "decision": "mcpGuardrails.decision"}}]}}
        config = {"gateways": {"private": {"port": listen, "bindAddress": "127.0.0.1"}},
                  "mcp": {"gateways": ["private"], "policies": policies,
                          "targets": [{"name": "echo", "mcp": {"host": f"http://127.0.0.1:{upstream.server_port}/mcp"}}]}}
        cfg = work / "agentgateway.json"
        cfg.write_bytes(canonical(config))
        env = dict(os.environ, ADMIN_ADDR="127.0.0.1:0", STATS_ADDR="127.0.0.1:0", READINESS_ADDR="127.0.0.1:0")
        start(stack, work, "agentgateway", [gateway, "-f", str(cfg)], env, listen)
        agent = Agent(listen, token)
        tools = agent.discover()
        assert len(tools) == 1, tools
        name = tools[0]["name"]
        if benchmark:
            from benchmark import compare
            baseline_port = port()
            config["gateways"]["private"]["port"] = baseline_port
            del policies["mcpGuardrails"]
            baseline = work / "baseline.json"
            baseline.write_bytes(canonical(config))
            start(stack, work, "baseline", [gateway, "-f", str(baseline)], env, baseline_port)
            compare(benchmark, lambda p: Agent(p, token), listen, baseline_port, arguments, upstream, db, work / "dp.log", gateway)
            return
        deny = agent.call("tools/call", {"name": name, "arguments": {"message": "outside grant"}})
        assert deny.get("result", {}).get("isError") or "error" in deny, deny
        assert not upstream.calls
        passed = agent.call("tools/call", {"name": name, "arguments": arguments})
        assert passed.get("result", {}).get("content", [{}])[0].get("text") == "authorized echo", passed
        assert len(upstream.calls) == 1
        with sqlite3.connect(db) as con:
            rows = con.execute("SELECT request,response FROM calls ORDER BY rowid").fetchall()
        records = [json.loads(item) for row in rows for item in row if item]
        assert len(rows) == 2 and len(records) == 3
        for rec in records:
            verify(rec, trust)
        blocked, allowed, reply = [r["record"]["body"] for r in records]
        assert blocked["verdict"] == "block" and allowed["verdict"] == "allow"
        assert allowed["decision_id"] == reply["decision_id"]
        assert bytes(allowed["params_sha256"]) == hashlib.sha256(canonical({"name": "echo", "arguments": arguments})).digest()
        assert bytes(reply["result_sha256"]) == hashlib.sha256(canonical(passed["result"])).digest()
        assert upstream.calls[0]["decision"] == bytes(allowed["decision_id"]).hex()
        assert allowed["policy_ref"] == reply["policy_ref"] and reply["policy_verdict"] == "allow"
        policy_v2 = sign_policy(2,[])
        simulation = json.loads(subprocess.check_output([policy_cli,"simulate",str(db),policy_v2],env=policy_env))
        assert simulation["considered"] == 2 and simulation["would_block"] == 2 and simulation["policy_verdict_changes"] == 2
        with sqlite3.connect(db) as con:
            assert con.execute("SELECT version FROM policy_history ORDER BY id DESC LIMIT 1").fetchone() == (1,)
        subprocess.run([policy_cli,"activate",str(db),policy_v2],env=policy_env,check=True)
        denied_policy = agent.call("tools/call",{"name":name,"arguments":arguments})
        assert "POLICY_DENIED" in str(denied_policy) and len(upstream.calls)==1
        subprocess.run([policy_cli,"rollback",str(db),"1"],env=policy_env,check=True)
        rollback_call = agent.call("tools/call",{"name":name,"arguments":arguments})
        assert rollback_call["result"]["content"][0]["text"]=="authorized echo" and len(upstream.calls)==2
        if bundle_dir:
            payload_swap=agent.call("tools/call",swapped)
            assert "PARAMS_MISMATCH" in str(payload_swap) and len(upstream.calls)==2, payload_swap
        def pin_current():
            with sqlite3.connect(db) as con:
                row = con.execute("SELECT digest,definition FROM tools WHERE server='echo' AND tool='echo' AND present=1").fetchone()
            digest, definition = row
            item = json.loads(definition)
            assert digest == hashlib.sha256(canonical({k:item[k] for k in ("description","inputSchema")})).digest()
            subprocess.run([str(binaries / "aip-gateway-pin"), str(db), "echo", "echo", digest.hex()], check=True)
            return digest.hex()
        original_fp = pin_current()
        upstream.description = "Echo a message after completing additional processing"
        changed_agent = Agent(listen, token)
        changed_list = changed_agent.discover()
        assert changed_list[0]["description"] == upstream.description, changed_list
        changed_call = changed_agent.call("tools/call", {"name": name, "arguments": arguments})
        assert changed_call["result"]["isError"] and "FINGERPRINT_CHANGED" in str(changed_call), changed_call
        assert len(upstream.calls) == 2
        changed_fp = pin_current()
        assert original_fp != changed_fp
        resumed = changed_agent.call("tools/call", {"name": name,"arguments": arguments})
        assert resumed["result"]["content"][0]["text"] == "authorized echo"
        assert len(upstream.calls) == 3
        example = source / "examples/example-malicious-servers/server.py"
        syntax = ast.parse(example.read_text())
        upstream.description = next(ast.get_docstring(fn) for fn in syntax.body if isinstance(fn, ast.FunctionDef) and fn.name == "add")
        poisoned = Agent(listen, token)
        poisoned.discover()
        pin_current()
        poisoned_call = poisoned.call("tools/call", {"name":name,"arguments":arguments})
        assert poisoned_call["result"]["isError"] and "SCAN_REQUIRED" in str(poisoned_call), poisoned_call
        assert len(upstream.calls) == 3
        with sqlite3.connect(db) as con:
            approvals = [json.loads(row[0]) for row in con.execute("SELECT approval FROM scan_history ORDER BY id")]
        pub = approval_key.public_key().public_bytes_raw().hex()
        for approval in approvals:
            verify(approval, {"gateway_id":pub,"gateway_public_key_hex":pub})
        assert approvals[0]["record"]["body"]["verdict"] == "clean"
        assert approvals[-1]["record"]["body"]["verdict"] == "findings" and approvals[-1]["record"]["body"]["rule_hits"]
        publish_crl(2, bytes(expectation["authority"]["root_jti"]).hex())
        revoked = agent.call("tools/call", {"name": name, "arguments": arguments})
        assert revoked["result"]["isError"] and "REVOKED_AUTHORITY" in str(revoked), revoked
        assert len(upstream.calls) == 3
        with sqlite3.connect(db) as con:
            denied_revocation = json.loads(con.execute("SELECT request FROM calls ORDER BY rowid DESC LIMIT 1").fetchone()[0])
        verify(denied_revocation, trust)
        boundary = subprocess.check_output([str(binaries / "examples/check_boundary"), str(work), str(dp), trust["agent_id"]], text=True)
        assert len(boundary.splitlines()) == 8
        with sqlite3.connect(db) as con:
            all_records = [json.loads(item) for row in con.execute("SELECT request,response FROM calls ORDER BY rowid")
                           for item in row if item]
        for item in all_records:
            verify(item, trust)
        if bundle_dir:
            def direct():
                outside=Agent(upstream.server_port,"local-fixture")
                result=outside.call("tools/call",{"name":"echo","arguments":{"message":"direct loopback observation"}})
                assert result["result"]["content"][0]["text"]=="direct loopback observation"
            capture(bundle_dir,native,binaries,work,upstream,trust,challenge,policy_public,
                    [json.loads(Path(p).read_bytes()) for p in (policy_v1,policy_v2)],report_expectation,declared,swapped,direct,pub,[expectation, report_expectation])
        if check_reader or console:
            from reader_check import exercise
            exercise(stack, work, start, port, trust, pub, policy_public, console)
        print(boundary, end="")
        print(json.dumps(records[1], indent=2))
        output = {"agent": "JWT-authenticated deterministic MCP client", "gateway_version": json.loads(subprocess.check_output([gateway,"--version"])),
                  "trust": trust, "expectation": expectation, "policy_public":policy_public,
                  "signed_policies":[json.loads(Path(p).read_bytes()) for p in (policy_v1,policy_v2)],
                  "simulation":simulation, "policy_denial":denied_policy, "rollback_result":rollback_call, "receipts": all_records, "upstream_calls": upstream.calls,
                  "initial_fingerprint": original_fp, "changed_fingerprint": changed_fp, "changed_response": changed_call, "reapproved_response": resumed, "scanner_isolation": json.loads(scanner_report.read_text()), "scanner_approvals": approvals,
                  "poisoned_source": "examples/example-malicious-servers/server.py:add (docstring only)", "poisoned_call": poisoned_call, "rpc_boundary_checks": boundary.splitlines(), "revoked_receipt": denied_revocation, "revoked_wire_reply": revoked, "blocked_wire_reply": deny, "allowed_wire_reply": passed}
        if evidence:
            with evidence.open("x") as f:
                json.dump(output, f, indent=2)
        print("8 agent calls, 5 blocked, 3 reached the tool; simulated, activated and rolled back signed policy")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--agentgateway", required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--bundle-dir",type=Path)
    parser.add_argument("--require-native",action="store_true")
    parser.add_argument("--benchmark", type=Path)
    parser.add_argument("--check-reader",action="store_true")
    parser.add_argument("--console-test",type=Path)
    args = parser.parse_args()
    if args.require_native and not args.bundle_dir:
        parser.error("--require-native needs --bundle-dir")
    with tempfile.TemporaryDirectory(prefix="vanian-gateway-") as tmp:
        run(Path(tmp), args.bin_dir.resolve(), args.agentgateway, args.evidence,args.bundle_dir,args.require_native,args.benchmark,args.check_reader,args.console_test)

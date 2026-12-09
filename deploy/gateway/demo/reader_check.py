"""Exercise the production HTTPS reader against the real MCP run's database."""

import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import sys


def exercise(stack, work, start, port, trust, approver, policy, console):
    reader = Path(__file__).resolve().parents[1] / "reader/reader.py"
    tenant, subject, role = "gateway-test", "enrolled-auditor", "Auditor"
    cfg = dict(
        tenant=tenant,
        group="Engineering",
        members={subject: role},
        gateway_id=trust["gateway_id"],
        gateway_key=trust["gateway_public_key_hex"],
        policy_key=policy,
        approver_key=approver,
    )
    config = work / "reader.json"
    config.write_text(json.dumps(cfg))
    token = secrets.token_hex(32)
    listen = port()
    argv = [
        sys.executable,
        str(reader),
        "--config",
        str(config),
        "--database",
        str(work / "evidence.sqlite"),
        "--cert",
        str(work / "reader.pem"),
        "--key",
        str(work / "reader.key"),
        "--port",
        str(listen),
    ]
    env = dict(os.environ, VANIAN_READER_TOKEN=token)
    start(stack, work, "reader", argv, env, listen)
    tls = ssl.create_default_context(cafile=work / "ca.pem")
    headers = {
        "Authorization": "Bearer " + token,
        "X-Vanian-Tenant": tenant,
        "X-Vanian-Subject": subject,
        "X-Vanian-Role": role,
    }

    def call(resource, status=200, method="GET", extra=None, destination=listen):
        con = http.client.HTTPSConnection("127.0.0.1", destination, context=tls, timeout=5)
        try:
            con.request(method, "/v1/gateway/" + resource, headers={**headers, **(extra or {})})
            response = con.getresponse()
            data = json.loads(response.read())
            assert response.status == status, (resource, response.status, data)
            if status == 200:
                assert response.getheader("X-Vanian-Tenant") == tenant
                assert data["meta"]["role"] == role and data["meta"]["mode"] == "live"
            return data
        finally:
            con.close()

    counts = {
        r: call(r)["total"]
        for r in [
            "decisions",
            "receipts",
            "servers",
            "tools",
            "agents",
            "inventory",
            "policies",
            "alerts",
        ]
    }
    assert counts == {
        "decisions": 16,
        "receipts": 19,
        "servers": 1,
        "tools": 1,
        "agents": 1,
        "inventory": 1,
        "policies": 2,
        "alerts": 13,
    }, counts
    malformed = call("receipts?reason=MALFORMED_PARAMS")["rows"]
    assert malformed and all(r["fields"]["paramsDigest"] == "" for r in malformed)
    assert call("servers")["rows"][0]["fields"]["findings"] == 1
    assert call("tools")["rows"][0]["fields"]["ruleHits"]
    assert call("policies?q=active")["total"] == 1
    assert call("alerts")["rows"][0]["state"] == "block"
    assert call("decisions?group=Finance")["total"] == 0
    first = call("receipts?size=1")["rows"][0]["id"]
    assert call("receipts?size=1&page=2")["rows"][0]["id"] != first
    assert call("receipts?id=" + first)["selected"]["id"] == first
    for key in headers:
        call("decisions", 403, extra={key: "wrong"})
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        call("policies", 405, method)
    call("alerts?size=0", 400)
    call("alerts?size=1&size=2", 400)
    call("unknown", 404)
    # A damaged signature must fail the entire response, even on page two.
    bad = work / "damaged.sqlite"
    with sqlite3.connect(work / "evidence.sqlite") as source, sqlite3.connect(bad) as copy:
        source.backup(copy)
        signed = json.loads(
            copy.execute("SELECT request FROM calls ORDER BY rowid LIMIT 1").fetchone()[0]
        )
        signed["signature"]["signature_bytes"][0] ^= 1
        copy.execute(
            "UPDATE calls SET request=? WHERE rowid=(SELECT MIN(rowid) FROM calls)",
            (json.dumps(signed).encode(),),
        )
    damaged = port()
    bad_args = argv.copy()
    bad_args[bad_args.index("--database") + 1] = str(bad)
    bad_args[-1] = str(damaged)
    start(stack, work, "damaged-reader", bad_args, env, damaged)
    call("receipts?size=1&page=2", 503, destination=damaged)
    print(json.dumps({"reader_contract": counts, "checked_signature_corruption": True}), flush=True)
    if console:
        test_env = dict(
            os.environ,
            VANIAN_TEST_GATEWAY=f"https://127.0.0.1:{listen}",
            VANIAN_TEST_TOKEN=token,
            VANIAN_TEST_AGENT=trust["agent_id"],
            NODE_EXTRA_CA_CERTS=str(work / "ca.pem"),
        )
        subprocess.run(
            ["node", "tests/gateway-browser.mjs"], env=test_env, cwd=console.resolve(), check=True
        )

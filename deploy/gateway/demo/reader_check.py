"""Exercise the production HTTPS reader against the real MCP run's database."""

from collections import Counter
from collections.abc import Callable, Mapping
from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import sys
from typing import Any
from urllib.parse import urlencode


def check_projections(call: Callable[[str], dict[str, Any]], role: str) -> dict[str, int]:
    """Compare the six new views with the original independently verified lists."""
    decisions = call("decisions")["rows"]
    blocked = [row for row in decisions if row["state"] == "block"]
    bound = [row for row in decisions if row["fields"]["agent"] and row["fields"]["authorization"]]
    receipts = call("receipts")["rows"]
    active = call("policies?q=active")["rows"]
    sources = {
        "analytics": decisions,
        "risk-analysis": blocked,
        "ai-adoption": bound,
        "audit-trails": receipts,
        "integrations": call("servers")["rows"],
        "settings": active,
    }
    reports = {}
    for resource, source in sources.items():
        listing = call(resource)
        assert listing["total"] == len(source) > 0
        assert [r["id"] for r in listing["rows"]] == [r["id"] for r in source]
        first = source[0]["id"]
        selection = urlencode({"id": first, "size": 1})
        page = call(resource + "?" + selection)
        assert page["selected"] == page["rows"][0] == listing["rows"][0]
        assert page.get("stats") == listing.get("stats")
        assert page.get("summaries") == listing.get("summaries")
        excluded = call(resource + "?" + selection + "&group=Finance")
        assert excluded["total"] == 0 and excluded["rows"] == [] and "selected" not in excluded
        assert not any(excluded.get("stats", {}).values())
        assert not any(excluded.get("summaries", {}).values())
        reports[resource] = listing

    for resource, summary, key in [
        ("analytics", "byDay", "day"),
        ("risk-analysis", "byReason", "reason"),
        ("ai-adoption", "byAgent", "agent"),
        ("audit-trails", "byPhase", "phase"),
    ]:
        counts = Counter(
            r["at"][:10] if key == "day" else r["fields"][key] for r in sources[resource]
        )
        buckets = reports[resource]["summaries"][summary]
        assert {item["name"]: item["value"] for item in buckets} == counts
        for label, count in counts.items():
            result = call(resource + "?" + urlencode({key: label}))
            assert result["total"] == count
            assert result["summaries"][summary] == [{"name": label, "value": count}]

    assert reports["analytics"]["stats"] == {"allowed": 3, "blocked": 13}
    assert reports["risk-analysis"]["stats"]["targets"] == len(
        {
            (r["fields"]["server"], r["fields"]["tool"])
            for r in blocked
            if r["fields"]["server"] and r["fields"]["tool"]
        }
    )
    assert reports["ai-adoption"]["stats"]["agents"] == len({r["fields"]["agent"] for r in bound})
    audit = reports["audit-trails"]
    assert audit["stats"] == {"requests": 16, "replies": 3}
    assert audit["rows"] == receipts
    assert reports["integrations"]["stats"] == {"tools": 1, "clean": 0, "findings": 1, "pending": 0}
    setting = reports["settings"]["rows"][0]["fields"]
    assert setting["role"] == role and setting["group"] == "Engineering"
    assert setting["digest"] == active[0]["fields"]["digest"]
    return {resource: view["total"] for resource, view in reports.items()}


def exercise(
    stack: ExitStack,
    work: Path,
    start: Callable[[ExitStack, Path, str, list[str], dict[str, str], int], object],
    port: Callable[[], int],
    trust: Mapping[str, str],
    approver: str,
    policy: str,
    console: Path | None,
) -> None:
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

    def call(
        resource: str,
        status: int = 200,
        method: str = "GET",
        extra: dict[str, str] | None = None,
        destination: int = listen,
    ) -> dict[str, Any]:
        con = http.client.HTTPSConnection("127.0.0.1", destination, context=tls, timeout=5)
        try:
            con.request(method, "/v1/gateway/" + resource, headers={**headers, **(extra or {})})
            response = con.getresponse()
            data = json.loads(response.read())
            assert isinstance(data, dict)
            assert response.status == status, (resource, response.status, data)
            if status == 200:
                assert response.getheader("X-Vanian-Tenant") == tenant
                assert data["meta"]["role"] == role and data["meta"]["mode"] == "live"
            else:
                assert not {"rows", "selected", "stats", "summaries"}.intersection(data)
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
    projections = check_projections(call, role)
    for resource in projections:
        for key in headers:
            call(resource, 403, extra={key: "wrong"})
        call(resource, 405, method="POST")
    counts.update(projections)
    # A damaged signature must fail the entire response, even on page two.
    bad = work / "damaged.sqlite"
    with sqlite3.connect(work / "evidence.sqlite") as source, sqlite3.connect(bad) as copy:
        source.backup(copy)
        for table, column, where in [
            ("calls", "request", "rowid=(SELECT MIN(rowid) FROM calls)"),
            ("tools", "scan", "present=1"),
            ("policies", "signed", "version=1"),
        ]:
            signed = json.loads(
                copy.execute(f"SELECT {column} FROM {table} WHERE {where}").fetchone()[0]
            )
            signed["signature"]["signature_bytes"][0] ^= 1
            copy.execute(
                f"UPDATE {table} SET {column}=? WHERE {where}",
                (json.dumps(signed).encode(),),
            )
    damaged = port()
    bad_args = argv.copy()
    bad_args[bad_args.index("--database") + 1] = str(bad)
    bad_args[-1] = str(damaged)
    start(stack, work, "damaged-reader", bad_args, env, damaged)
    for resource in ["receipts", *projections]:
        call(resource + "?size=1&page=2", 503, destination=damaged)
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

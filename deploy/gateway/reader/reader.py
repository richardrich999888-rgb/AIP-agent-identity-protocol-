"""Tenant-bound HTTPS reader for one gateway database. Requires cryptography."""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterator
import contextlib
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import ssl
import time
from typing import TYPE_CHECKING, Any, TypedDict
from urllib.parse import parse_qsl, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# The fallback implements the same DB-API but ships without typing metadata.
# Check the loaded SQLite engine for the DB/WAL page-size fix before opening a database.
if not TYPE_CHECKING and sqlite3.sqlite_version_info < (3, 54, 0):
    from pysqlite3 import dbapi2 as sqlite3
if sqlite3.sqlite_version_info < (3, 54, 0):
    raise RuntimeError("Gateway reader requires SQLite 3.54.0 or later")

REPORTS = {"analytics", "risk-analysis", "ai-adoption", "audit-trails", "integrations", "settings"}
RESOURCES = REPORTS | {
    "decisions",
    "receipts",
    "servers",
    "tools",
    "agents",
    "inventory",
    "policies",
    "alerts",
}
SOURCE = "VANIAN Gateway"
MAX_ROWS = 50000
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
EXACT_FILTERS = {
    "day",
    "agent",
    "decisionId",
    "server",
    "tool",
    "policy",
    "phase",
    "decision",
    "reason",
}


class ReaderConfig(TypedDict):
    tenant: str
    group: str
    members: dict[str, str]
    gateway_id: str
    gateway_key: str
    policy_key: str
    approver_key: str


class Row(TypedDict):
    id: str
    name: str
    at: str
    state: str
    source: str
    group: str
    fields: dict[str, str | int | bool]


def iso(ms: int) -> str:
    return (
        datetime.fromtimestamp(ms / 1000, timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def octets(value: object, length: int) -> bytes:
    if (
        not isinstance(value, list)
        or len(value) != length
        or any(type(x) is not int for x in value)
    ):
        raise ValueError("malformed byte array")
    return bytes(value)


def optional_digest(value: object) -> str:
    return "" if value is None else octets(value, 32).hex()


def checked(
    raw: bytes, identity: str, public: str, kinds: set[str]
) -> tuple[dict[str, Any], int, str]:
    # Bound the signed envelope and enforce the producer's 256 KiB canonical record budget.
    if len(raw) > 512 * 1024:
        raise ValueError("oversized signed record")
    envelope = json.loads(raw)
    record, sig = envelope["record"], envelope["signature"]
    data = json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()
    digest = hashlib.sha256(data).digest()
    if (
        len(data) > 256 * 1024
        or record["type"] not in kinds
        or sig["algorithm"] != "Ed25519"
        or sig["signer_id"] != identity
        or octets(sig["payload_hash"], 32) != digest
    ):
        raise ValueError("signature envelope mismatch")
    preimage = (
        b"\x01"
        + identity.encode()
        + sig["timestamp"].to_bytes(8, "little")
        + octets(sig["nonce"], 16)
        + digest
    )
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        octets(sig["signature_bytes"], 64), hashlib.sha256(preimage).digest()
    )
    return record["body"], sig["timestamp"], digest.hex()


def row(
    group: str, identifier: str, name: str, at: int, state: str, **fields: str | int | bool
) -> Row:
    return dict(
        id=identifier, name=name, at=iso(at), state=state, source=SOURCE, group=group, fields=fields
    )


def rows(db: sqlite3.Connection, resource: str, cfg: ReaderConfig) -> Iterator[Row]:
    group = cfg["group"]

    def records(sql: str) -> Iterator[tuple[Any, ...]]:
        for count, item in enumerate(db.execute(sql)):
            if count >= MAX_ROWS:
                raise RuntimeError("read window exceeds configured capacity")
            yield item

    if resource in {"servers", "tools", "integrations"}:
        servers: dict[str, tuple[int, list[Row]]] = {
            s: (at, []) for s, at in records("SELECT server,observed_ms FROM server_lists")
        }
        for server, tool, digest, signed, changed, indexed_verdict in records(
            "SELECT server,tool,digest,scan,changed,scan_verdict FROM tools WHERE present=1"
        ):
            if server not in servers or not tool or len(digest) != 32:
                raise ValueError("inventory needs a fresh complete list")
            verdict, hits = "Pending", []
            if signed is not None:
                approval, _, _ = checked(
                    signed, cfg["approver_key"], cfg["approver_key"], {"vanian.gateway.approval.v1"}
                )
                fp = approval["fingerprint"]
                if (fp["server"], fp["tool"], octets(fp["sha256"], 32)) != (server, tool, digest):
                    raise ValueError("scan binding mismatch")
                verdict, hits = approval["verdict"], approval["rule_hits"]
                if resource == "integrations" and (
                    verdict != indexed_verdict or verdict not in {"clean", "findings"}
                ):
                    raise ValueError("scan unavailable or inconsistent")
            elif resource == "integrations" and indexed_verdict is not None:
                raise ValueError("missing signed scan")
            at, tools = servers[server]
            identifier = json.dumps([server, tool], separators=(",", ":"))
            entry = row(
                group,
                identifier,
                tool,
                at,
                "Changed" if changed else verdict,
                server=server,
                fingerprint=digest.hex(),
                scan=verdict,
                ruleHits=", ".join(hits),
            )
            tools.append(entry)
        for server, (at, tools) in servers.items():
            if not server or not at:
                raise ValueError("invalid server observation")
            if resource == "tools":
                yield from tools
            else:
                counts = {
                    key: sum(t["fields"]["scan"] == key for t in tools)
                    for key in ("clean", "findings", "Pending")
                }
                detail = (
                    {"server": server}
                    if resource == "integrations"
                    else {"toolNames": ", ".join(t["name"] for t in tools)}
                )
                yield row(
                    group,
                    server,
                    server,
                    at,
                    "Observed",
                    tools=len(tools),
                    clean=counts["clean"],
                    findings=counts["findings"],
                    pending=counts["Pending"],
                    **detail,
                )
        return
    if resource in {"policies", "settings"}:
        active = db.execute(
            "SELECT version FROM policy_history ORDER BY id DESC LIMIT 1"
        ).fetchone()
        for version, stored_digest, signed in records("SELECT version,digest,signed FROM policies"):
            policy, at, digest = checked(
                signed, cfg["policy_key"], cfg["policy_key"], {"vanian.gateway.policy.v1"}
            )
            if version != policy["version"] or stored_digest.hex() != digest:
                raise ValueError("policy index mismatch")
            if resource == "settings":
                if active != (version,):
                    continue
                if (
                    not 0 < version < 2**53
                    or type(policy["approved_clean_only"]) is not bool
                    or not isinstance(policy["rules"], list)
                ):
                    raise ValueError("invalid active policy")
            yield row(
                group,
                str(version),
                f"Policy v{version}",
                at,
                "Active" if active == (version,) else "Historical",
                version=version,
                rules=len(policy["rules"]),
                approvedCleanOnly=policy["approved_clean_only"],
                digest=digest,
            )
        return
    agents: dict[str, list[int]] = {}
    for key, request, reply, result_hash in records(
        "SELECT id,request,response,result_hash FROM calls"
    ):
        body, _, digest = checked(
            request,
            cfg["gateway_id"],
            cfg["gateway_key"],
            {"vanian.gateway.request.v1", "vanian.gateway.request.v2"},
        )
        if octets(body["decision_id"], 16) != key:
            raise ValueError("decision index mismatch")
        decision, agent = key.hex(), body["agent_id"] or ""
        target = (body["server"] or "Unknown server") + " / " + (body["tool"] or "Unknown tool")
        at, verdict = body["time_ms"], body["verdict"]
        if verdict not in {"allow", "block"} or not body["reason"]:
            raise ValueError("invalid decision")
        fields = dict(
            decision=verdict,
            agent=agent,
            server=body["server"] or "",
            tool=body["tool"] or "",
            reason=body["reason"],
            authorization=optional_digest(body["authorization_ref"]),
            policy=optional_digest(body.get("policy_ref")),
            decisionId=decision,
        )
        if resource in {"agents", "inventory"}:
            if agent and body["authorization_ref"]:
                activity = agents.setdefault(agent, [at, 0, 0])
                activity[0] = max(activity[0], at)
                activity[1] += 1
                activity[2] += verdict == "allow"
        elif resource in {"decisions", "analytics", "risk-analysis", "ai-adoption", "alerts"}:
            if resource == "alerts" and verdict != "block":
                continue
            yield row(
                group,
                decision,
                body["reason"] if resource == "alerts" else target,
                at,
                verdict,
                **fields,
            )
        elif resource in {"receipts", "audit-trails"}:
            if (reply is None) != (result_hash is None):
                raise ValueError("incomplete reply record")
            yield row(
                group,
                decision + "/request",
                target,
                at,
                "Verified",
                phase="request",
                digest=digest,
                paramsDigest=optional_digest(body["params_sha256"]),
                **fields,
            )
            if reply is not None:
                result, _, signed_digest = checked(
                    reply,
                    cfg["gateway_id"],
                    cfg["gateway_key"],
                    {"vanian.gateway.response.v1", "vanian.gateway.response.v2"},
                )
                if (
                    octets(result["decision_id"], 16) != key
                    or verdict != "allow"
                    or octets(result["result_sha256"], 32) != result_hash
                    or (
                        "policy_verdict" in body
                        and result.get("policy_ref") != body.get("policy_ref")
                    )
                    or result.get("policy_verdict") != body.get("policy_verdict")
                ):
                    raise ValueError("reply binding mismatch")
                yield row(
                    group,
                    decision + "/reply",
                    target,
                    result["time_ms"],
                    "Verified",
                    phase="reply",
                    digest=signed_digest,
                    resultDigest=result_hash.hex(),
                    **fields,
                )
    for agent, (at, total, allowed) in agents.items():
        yield row(
            group,
            agent,
            agent,
            at,
            "Authority verified",
            agent=agent,
            calls=total,
            allowed=allowed,
            blocked=total - allowed,
        )


class BadQuery(Exception):
    pass


def summarize(resource: str, scoped: list[Row]) -> dict[str, object]:
    # Count the complete filtered transaction before pagination, never just visible rows.
    fields = [r["fields"] for r in scoped]
    if resource == "integrations":
        return {
            "stats": {
                key: sum(int(f[key]) for f in fields)
                for key in ("tools", "clean", "findings", "pending")
            }
        }
    if resource == "settings":
        return {}
    if resource == "analytics":
        verdicts = Counter(f["decision"] for f in fields)
        stats = {"allowed": verdicts["allow"], "blocked": verdicts["block"]}
        chart, counts = "byDay", Counter(r["at"][:10] for r in scoped)
    elif resource == "audit-trails":
        chart, counts = "byPhase", Counter(str(f["phase"]) for f in fields)
        stats = {"requests": counts["request"], "replies": counts["reply"]}
    else:
        # Logical agent counts require both a signed identity and an authority reference.
        agents = Counter(str(f["agent"]) for f in fields if f["agent"] and f["authorization"])
        # Names are unique per server. Missing target components contribute no target.
        targets = {(f["server"], f["tool"]) for f in fields if f["server"] and f["tool"]}
        stats = {"agents": len(agents)}
        if resource == "risk-analysis":
            stats["targets"] = len(targets)
            chart, counts = "byReason", Counter(str(f["reason"]) for f in fields)
        else:
            stats["servers"] = len({f["server"] for f in fields if f["server"]})
            stats["tools"] = len(targets)
            chart, counts = "byAgent", agents
    # Bound chart labels independently of the exact counts above, with stable tie-breaks.
    series = sorted(counts.items())
    if chart != "byDay":
        series = sorted(series, key=lambda item: -item[1])[:20]
    return {
        "stats": stats,
        "summaries": {chart: [{"name": key, "value": count} for key, count in series]},
    }


def listing(
    database: Path, cfg: ReaderConfig, resource: str, role: str, params: dict[str, str]
) -> dict[str, object]:
    def number(key: str, default: int, maximum: int) -> int:
        value = params.get(key, str(default))
        if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= maximum:
            raise BadQuery(key)
        return int(value)

    days, page, size = number("days", 30, 366), number("page", 1, 1000000), number("size", 25, 100)
    group, query = params.get("group", "All"), params.get("q", "").casefold()
    order, direction = params.get("sort", "at"), params.get("dir", "desc")
    if direction not in {"asc", "desc"}:
        raise BadQuery("dir")
    now = time.time_ns() // 1_000_000
    start, end = iso(now - days * 86400000), iso(now)
    with contextlib.closing(
        sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
    ) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        data = list(rows(db, resource, cfg))
    if resource in REPORTS and not 0 < len(data) <= MAX_ROWS:
        raise ValueError("source missing or exceeds capacity")
    control = {"group", "days", "q", "sort", "dir", "page", "size", "id", "view", "tab"}
    filters = {k: v for k, v in params.items() if k not in control and v}
    scoped = []
    for r in data:
        if group.casefold() not in {"all", "all groups", ""} and r["group"] != group:
            continue
        if not start <= r["at"] <= end:
            continue
        f = r["fields"]
        if resource == "risk-analysis" and f["decision"] != "block":
            continue
        if resource == "ai-adoption" and not (f["agent"] and f["authorization"]):
            continue
        if resource == "settings":
            f.update(role=role, group=cfg["group"])
        if query and not any(
            query in str(value).casefold()
            for value in (r["name"], r["id"], r["state"], *r["fields"].values())
        ):
            continue
        # Identifiers are literal, including case and the value "all".
        cells = {**f, **r, "day": r["at"][:10]}
        if any(str(cells.get(k, "")) != v for k, v in filters.items()):
            continue
        scoped.append(r)

    def sort_key(r: Row) -> tuple[int, str | int | float, str]:
        value = r.get(order, r["fields"].get(order, ""))
        if isinstance(value, (bool, int, float)):
            return (0, value, r["id"])
        return (1, str(value), r["id"])

    scoped.sort(key=sort_key, reverse=direction == "desc")
    selected = next((r for r in scoped if r["id"] == params.get("id")), None)
    result: dict[str, object] = dict(
        meta=dict(
            mode="live",
            source=SOURCE,
            asOf=max((r["at"] for r in scoped), default=end),
            processedAt=end,
            status="Read-only gateway database",
            start=start,
            end=end,
            days=days,
            group=group,
            role=role,
        ),
        rows=scoped[(page - 1) * size : page * size],
        total=len(scoped),
        page=page,
        pageSize=size,
        groups=[cfg["group"]],
    )
    if selected:
        result["selected"] = selected
    if resource in REPORTS:
        result.update(summarize(resource, scoped))
    # Expose filter options only for the current selection, never outside the role or window.
    keys = {
        "analytics": {"decision", "day"},
        "risk-analysis": {"reason"},
        "ai-adoption": {"agent"},
        "audit-trails": {"phase"},
    }.get(resource, set())
    keys.update(filters.keys() & EXACT_FILTERS)
    if keys:
        facets = {}
        for key in sorted(keys):
            options = {
                r["at"][:10] if key == "day" else str(r["fields"].get(key, "")) for r in scoped
            }
            facets[key] = sorted(options - {""})[:100]
        result["facets"] = facets
    return result


class ReaderServer(ThreadingHTTPServer):
    config: ReaderConfig
    database: Path
    bearer: bytes


class Handler(BaseHTTPRequestHandler):
    server: ReaderServer

    def log_message(self, *args: object) -> None:
        pass

    def reply(self, status: int, value: object, tenant: str | None = None) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        if len(body) > MAX_RESPONSE_BYTES:
            status, body = 503, b'{"error":"EVIDENCE_UNAVAILABLE"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if tenant:
            self.send_header("X-Vanian-Tenant", tenant)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        cfg = self.server.config
        tenant, role, subject = [
            self.headers.get("X-Vanian-" + k, "") for k in ("Tenant", "Role", "Subject")
        ]
        if (
            not hmac.compare_digest(
                self.headers.get("Authorization", "").encode(), self.server.bearer
            )
            or tenant != cfg["tenant"]
            or role not in ("Analyst", "Administrator", "Auditor")
            or cfg["members"].get(subject) != role
        ):
            return self.reply(403, {"error": "ACCESS_DENIED"})
        url = urlsplit(self.path)
        resource = url.path.removeprefix("/v1/gateway/")
        if resource not in RESOURCES or not url.path.startswith("/v1/gateway/"):
            return self.reply(404, {"error": "UNKNOWN_RESOURCE"})
        try:
            if len(self.path.encode()) > 4096:
                raise BadQuery("size")
            pairs = parse_qsl(url.query, max_num_fields=32, keep_blank_values=True)
            if len(dict(pairs)) != len(pairs):
                raise BadQuery("duplicate")
        except (BadQuery, ValueError):
            return self.reply(400, {"error": "INVALID_QUERY"})
        try:
            data = listing(self.server.database, cfg, resource, role, dict(pairs))
        except BadQuery:
            return self.reply(400, {"error": "INVALID_QUERY"})
        except Exception:
            return self.reply(503, {"error": "EVIDENCE_UNAVAILABLE"})
        self.reply(200, data, tenant)

    def reject_write(self) -> None:
        self.reply(405, {"error": "READ_ONLY"})

    do_POST = do_PUT = do_PATCH = do_DELETE = reject_write


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("config", "database", "cert", "key"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--port", type=int, default=9443)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text())
    secret = os.environ["VANIAN_READER_TOKEN"]
    if len(secret.encode()) < 32 or not cfg["tenant"] or not cfg["group"]:
        raise ValueError("missing reader configuration")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    server = ReaderServer(("127.0.0.1", args.port), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.config, server.database, server.bearer = (
        cfg,
        args.database,
        ("Bearer " + secret).encode(),
    )
    server.serve_forever()

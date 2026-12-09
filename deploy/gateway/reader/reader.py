"""Tenant-bound HTTPS reader for one gateway database. Requires cryptography."""

import argparse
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
from urllib.parse import parse_qsl, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# The system library can predate the DB/WAL page-size fix. Check before opening a database.
if sqlite3.sqlite_version_info < (3, 54, 0):
    from pysqlite3 import dbapi2 as sqlite3
if sqlite3.sqlite_version_info < (3, 54, 0):
    raise RuntimeError("Gateway reader requires SQLite 3.54.0 or later")

RESOURCES = {"decisions", "receipts", "servers", "tools", "agents", "inventory", "policies", "alerts"}
SOURCE = "VANIAN Gateway"
MAX_ROWS = 50000


def iso(ms):
    return (
        datetime.fromtimestamp(ms / 1000, timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def checked(raw, identity, public, kinds):
    envelope = json.loads(raw)
    record, sig = envelope["record"], envelope["signature"]
    data = json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()
    digest = hashlib.sha256(data).digest()
    if (
        record["type"] not in kinds
        or sig["algorithm"] != "Ed25519"
        or sig["signer_id"] != identity
        or bytes(sig["payload_hash"]) != digest
        or len(sig["nonce"]) != 16
    ):
        raise ValueError("signature envelope mismatch")
    preimage = (
        b"\x01"
        + identity.encode()
        + sig["timestamp"].to_bytes(8, "little")
        + bytes(sig["nonce"])
        + digest
    )
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        bytes(sig["signature_bytes"]), hashlib.sha256(preimage).digest()
    )
    return record["body"], sig["timestamp"], digest.hex()


def row(group, identifier, name, at, state, **fields):
    return dict(
        id=identifier, name=name, at=iso(at), state=state, source=SOURCE, group=group, fields=fields
    )


def rows(db, resource, cfg):
    group = cfg["group"]

    def records(sql):
        for count, item in enumerate(db.execute(sql)):
            if count >= MAX_ROWS:
                raise RuntimeError("read window exceeds configured capacity")
            yield item

    if resource in {"servers", "tools"}:
        servers = {s: [at, []] for s, at in records("SELECT server,observed_ms FROM server_lists")}
        for server, tool, digest, signed, changed in records(
            "SELECT server,tool,digest,scan,changed FROM tools WHERE present=1"
        ):
            if server not in servers:
                raise ValueError("inventory needs a fresh complete list")
            verdict, hits = "Pending", []
            if signed:
                approval, _, _ = checked(
                    signed, cfg["approver_key"], cfg["approver_key"], {"vanian.gateway.approval.v1"}
                )
                fp = approval["fingerprint"]
                if (fp["server"], fp["tool"], bytes(fp["sha256"])) != (server, tool, digest):
                    raise ValueError("scan binding mismatch")
                verdict, hits = approval["verdict"], approval["rule_hits"]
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
            if resource == "tools":
                yield from tools
            else:
                counts = {
                    key: sum(t["fields"]["scan"] == key for t in tools)
                    for key in ("clean", "findings", "Pending")
                }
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
                    toolNames=", ".join(t["name"] for t in tools),
                )
        return
    if resource == "policies":
        active = db.execute("SELECT version FROM policy_history ORDER BY id DESC LIMIT 1").fetchone()
        for version, stored_digest, signed in records("SELECT version,digest,signed FROM policies"):
            policy, at, digest = checked(
                signed, cfg["policy_key"], cfg["policy_key"], {"vanian.gateway.policy.v1"}
            )
            if version != policy["version"] or stored_digest.hex() != digest:
                raise ValueError("policy index mismatch")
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
    agents = {}
    for key, request, reply in records("SELECT id,request,response FROM calls"):
        body, _, digest = checked(
            request,
            cfg["gateway_id"],
            cfg["gateway_key"],
            {"vanian.gateway.request.v1", "vanian.gateway.request.v2"},
        )
        if bytes(body["decision_id"]) != key:
            raise ValueError("decision index mismatch")
        decision, agent = key.hex(), body["agent_id"] or ""
        target = (body["server"] or "Unknown server") + " / " + (body["tool"] or "Unknown tool")
        at, verdict = body["time_ms"], body["verdict"]
        fields = dict(
            decision=verdict,
            agent=agent,
            server=body["server"] or "",
            tool=body["tool"] or "",
            reason=body["reason"],
            authorization=bytes(body["authorization_ref"] or []).hex(),
            policy=bytes(body.get("policy_ref") or []).hex(),
            decisionId=decision,
        )
        if resource in {"agents", "inventory"}:
            if agent and body["authorization_ref"]:
                entry = agents.setdefault(agent, [at, 0, 0])
                entry[0] = max(entry[0], at)
                entry[1] += 1
                entry[2] += verdict == "allow"
        elif resource == "decisions" or (resource == "alerts" and verdict == "block"):
            yield row(
                group,
                decision,
                target if resource == "decisions" else body["reason"],
                at,
                verdict,
                **fields,
            )
        elif resource == "receipts":
            yield row(
                group,
                decision + "/request",
                target,
                at,
                "Verified",
                phase="request",
                digest=digest,
                paramsDigest=bytes(body["params_sha256"] or []).hex(),
                **fields,
            )
            if reply:
                result, _, signed_digest = checked(
                    reply,
                    cfg["gateway_id"],
                    cfg["gateway_key"],
                    {"vanian.gateway.response.v1", "vanian.gateway.response.v2"},
                )
                if bytes(result["decision_id"]) != key or verdict != "allow":
                    raise ValueError("reply binding mismatch")
                yield row(
                    group,
                    decision + "/reply",
                    target,
                    result["time_ms"],
                    "Verified",
                    phase="reply",
                    digest=signed_digest,
                    resultDigest=bytes(result["result_sha256"]).hex(),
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


def listing(database, cfg, resource, role, params):
    def number(key, default, maximum):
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
    start = now - days * 86400000
    with contextlib.closing(
        sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
    ) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        data = list(rows(db, resource, cfg))
    as_of = max((r["at"] for r in data), default=iso(now))
    scoped = []
    for r in data:
        cells = {**r["fields"], **r}
        if group.casefold() not in {"all", "all groups", ""} and r["group"] != group:
            continue
        if not iso(start) <= r["at"] <= iso(now):
            continue
        if query and not any(
            query in str(value).casefold()
            for value in (r["name"], r["id"], r["state"], *r["fields"].values())
        ):
            continue
        control = {"group", "days", "q", "sort", "dir", "page", "size", "id", "view", "tab"}
        if any(
            str(cells.get(k, "")).casefold() != v.casefold()
            for k, v in params.items()
            if k not in control and v and v.casefold() != "all"
        ):
            continue
        scoped.append(r)

    def sort_key(r):
        value = r.get(order, r["fields"].get(order, ""))
        if isinstance(value, (bool, int, float)):
            return (0, value, r["id"])
        return (1, str(value), r["id"])

    scoped.sort(key=sort_key, reverse=direction == "desc")
    selected = next((r for r in scoped if r["id"] == params.get("id")), None)
    result = dict(
        meta=dict(
            mode="live",
            source=SOURCE,
            asOf=as_of,
            processedAt=iso(now),
            status="Read-only gateway database",
            start=iso(start),
            end=iso(now),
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
    return result


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, value, tenant=None):
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if tenant:
            self.send_header("X-Vanian-Tenant", tenant)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        cfg = self.server.config
        tenant, role, subject = [
            self.headers.get("X-Vanian-" + k, "") for k in ("Tenant", "Role", "Subject")
        ]
        if (
            not hmac.compare_digest(self.headers.get("Authorization", "").encode(), self.server.bearer)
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

    def reject_write(self):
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
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.config, server.database, server.bearer = cfg, args.database, ("Bearer " + secret).encode()
    server.serve_forever()

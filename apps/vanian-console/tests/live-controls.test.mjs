import assert from "node:assert/strict";
import test from "node:test";
import { tsImport } from "tsx/esm/api";
import { createReader } from "../bridge/service.mjs";

const { live } = await tsImport("../src/server/live.ts", import.meta.url);
const { pages } = await tsImport("../src/navigation.ts", import.meta.url);
const tenant = "test-tenant";
const subject = "test-operator";
const token = "console-source-test-only-credential";
const env = {
  VANIAN_API_ORIGIN: "https://reader.invalid",
  VANIAN_API_TOKEN: token,
  VANIAN_LIVE_MEMBERS: JSON.stringify({ [subject]: { tenant, role: "Administrator" } }),
};
const headers = { "X-Vanian-Tenant": tenant, "Content-Type": "application/json" };
const now = "2026-12-10T00:00:00.000Z";

function read(api, options = {}) {
  const req = new Request("https://console.invalid/api/" + api, {
    method: options.method || "GET",
    headers: { "oai-authenticated-user-id": options.subject ?? subject },
  });
  return live(req, api, new URLSearchParams(options.query), { ...env, ...options.env });
}

function fault(status, code) {
  return (error) => error.status === status && error.code === code
    && !error.message.includes("PRIVATE_FIXTURE");
}

function fixture(fields = {}) {
  const row = { id: "entry", name: "Observation", at: now, source: "Reader fixture",
    state: "Signed", group: "Finance", fields };
  return {
    meta: { mode: "live", source: "Reader fixture", asOf: now, processedAt: now,
      status: "Verified", start: now, end: now, days: 1, group: "All groups", role: "Administrator" },
    total: 1, page: 1, pageSize: 10, rows: [row],
    selected: row, references: [row], sensors: [row],
  };
}

test("all 32 views outside the original reader set preserve the archive-only unsupported status", async (t) => {
  const reader = createReader({ sourceClassification: "customer-runtime", tenant,
    group: "Finance", members: { [subject]: "Administrator" } }, token);
  const upstream = t.mock.method(globalThis, "fetch", (url, init) => reader(new Request(url, init)));
  const qualifiedScreens = new Set(["home", "security-posture", "sniffer-dog", "runtime-activity",
    "attribution", "agent-lineage", "verification", "identity-authorization", "evidence-audit",
    "mcp-servers", "ai-agents", "agent-inventory", "policies", "alerts"]);
  const unsupported = pages.filter((page) => !qualifiedScreens.has(page.slug));
  assert.equal(unsupported.length, 32);
  for (const page of unsupported) {
    await assert.rejects(read(page.api), fault(501, "LIVE_VIEW_UNSUPPORTED"), page.slug);
  }
  assert.equal(upstream.mock.callCount(), 32);
  await assert.rejects(read("overview"), fault(503, "SOURCE_UNAVAILABLE"));
});

test("unsupported resources still check membership and role, and the live API refuses writes", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", () => { throw Error("unexpected source access"); });
  const analyst = { VANIAN_LIVE_MEMBERS: JSON.stringify({ [subject]: { tenant, role: "Analyst" } }) };
  await assert.rejects(read("admin/billing", { env: analyst }), fault(403, "ACCESS_DENIED"));
  await assert.rejects(read("overview", { subject: "unassigned" }), fault(403, "ACCESS_DENIED"));
  await assert.rejects(read("policies", { method: "POST" }), fault(409, "CAPABILITY_UNAVAILABLE"));
  assert.equal(upstream.mock.callCount(), 0);
});

test("Retry distinguishes malformed JSON from broken or partial transfer and reads fresh rows", async (t) => {
  const replies = [
    () => new Response('{"PRIVATE_FIXTURE":', { headers }),
    () => new Response(new ReadableStream({
      start(controller) { controller.error(new Error("PRIVATE_FIXTURE")); },
    }), { headers }),
    () => Response.json(fixture(), { headers, status: 206 }),
    () => Response.json(fixture({ observation: "recovered" }), { headers }),
  ];
  t.mock.method(globalThis, "fetch", () => replies.shift()());
  await assert.rejects(read("overview"), fault(503, "SOURCE_INVALID_JSON"));
  await assert.rejects(read("overview"), fault(503, "SOURCE_INTERRUPTED"));
  await assert.rejects(read("overview"), fault(503, "SOURCE_INTERRUPTED"));
  const recovered = await read("overview");
  assert.equal(recovered.rows[0].fields.observation, "recovered");
});

test("an unverified source returns 503 before Retry can recover a valid row", async (t) => {
  const listing = fixture();
  const body = JSON.stringify(listing);
  const replies = [
    new Response(null, { status: 302, headers: { Location: "https://other.invalid" } }),
    Response.json(listing, { headers: { ...headers, "X-Vanian-Tenant": "other-tenant" } }),
    Response.json({ ...listing, meta: { ...listing.meta, role: "Auditor" } }, { headers }),
    new Response(body, { headers: { ...headers, "Content-Length": String(Buffer.byteLength(body) + 1) } }),
    Response.json(listing, { headers }),
  ];
  t.mock.method(globalThis, "fetch", () => replies.shift());
  for (const code of ["SOURCE_REDIRECT", "TENANT_MISMATCH", "INVALID_CONTRACT", "SOURCE_INTERRUPTED"]) {
    await assert.rejects(read("overview"), fault(503, code));
  }
  assert.equal((await read("overview")).rows[0].id, "entry");
});

test("live listing enforces the response limit on declared and streamed bytes", async (t) => {
  const max = 8 * 1024 * 1024;
  const replies = [
    () => new Response("{}", { headers: { ...headers, "Content-Length": String(max + 1) } }),
    () => new Response(new Uint8Array(max + 1), { headers }),
  ];
  t.mock.method(globalThis, "fetch", () => replies.shift()());
  for (let n = 0; n < 2; n++) await assert.rejects(read("overview"), fault(503, "SOURCE_TOO_LARGE"));
});

test("live rows, detail, references, sensors and filter options withhold raw tool content", async (t) => {
  const canary = "PRIVATE_FIXTURE";
  const keys = ["prompt", "tool.args", "arguments", "tool_call.arguments", "PARAMETERS",
    "toolResult", "tool_output", "payload", "requestBody", "toolCall", "result"];
  const fields = Object.fromEntries(keys.map((key) => [key, canary]));
  const digest = "a".repeat(64);
  const listing = fixture({ ...fields, decisionId: "decision-1", toolPayloadSha256: digest, promptTokens: 2 });
  listing.facets = { toolResult: [canary], group: ["Finance"] };
  listing.summaries = { parameters: [{ name: canary, value: 1 }], activity: [{ name: "Observed", value: 1 }] };
  const upstream = t.mock.method(globalThis, "fetch", () => Response.json(listing, { headers }));
  const result = await read("runtime");
  assert.ok(!JSON.stringify(result).includes(canary));
  for (const row of [...result.rows, result.selected, ...result.references, ...result.sensors]) {
    for (const key of keys) assert.equal(row.fields[key], "[Redacted by console policy]");
    assert.equal(row.fields.toolPayloadSha256, digest);
    assert.equal(row.fields.promptTokens, 2);
    assert.equal(row.fields.decisionId, "decision-1");
  }
  assert.deepEqual(result.facets, { group: ["Finance"] });
  assert.deepEqual(result.summaries, { activity: [{ name: "Observed", value: 1 }] });
  upstream.mock.mockImplementation(() => Response.json(fixture({ arguments: { detail: canary } }), { headers }));
  await assert.rejects(read("runtime"), fault(503, "INVALID_CONTRACT"));
});

const gateway = {
  VANIAN_GATEWAY_ORIGIN: "https://gateway.invalid",
  VANIAN_GATEWAY_TOKEN: "fixture-gateway-credential",
};

test("the six gateway views use the enrolled reader, preserve exact filters and deny writes", async (t) => {
  const routes = {
    analytics: "analytics",
    "analytics/risk-analysis": "risk-analysis",
    "analytics/ai-adoption": "ai-adoption",
    audit: "audit-trails",
    integrations: "integrations",
    settings: "settings",
  };
  const query = { days: "14", group: "Finance", day: "2026-12-10", agent: "a+b",
    reason: "POLICY_DENIED", server: "all", tool: "query", decisionId: "d".repeat(32),
    phase: "reply", policy: "b".repeat(64), decision: "allow" };
  const requests = [];
  t.mock.method(globalThis, "fetch", (url, init) => {
    requests.push(new Request(url, init));
    return new Response(null, { status: 503 });
  });
  for (const [api, resource] of Object.entries(routes)) {
    await assert.rejects(read(api, { env: gateway, query }), fault(503, "SOURCE_UNAVAILABLE"));
    const req = requests.at(-1);
    const url = new URL(req.url);
    assert.equal(url.origin + url.pathname, "https://gateway.invalid/v1/gateway/" + resource);
    assert.deepEqual(Object.fromEntries(url.searchParams), query);
    assert.equal(req.headers.get("X-Vanian-Subject"), subject);
    assert.equal(req.headers.get("X-Vanian-Role"), "Administrator");
    assert.equal(req.headers.get("X-Vanian-Tenant"), tenant);
    assert.equal(req.headers.get("Authorization"), "Bearer " + gateway.VANIAN_GATEWAY_TOKEN);
    await assert.rejects(read(api, { env: gateway, method: "POST" }), fault(409, "CAPABILITY_UNAVAILABLE"));
    await assert.rejects(read(api, { env: gateway, subject: "unknown" }), fault(403, "ACCESS_DENIED"));
  }
  assert.equal(requests.length, 6);
});

test("scoped gateway analytics reject partial, unrelated or contradictory results before display", async (t) => {
  const source = "VANIAN Gateway";
  const id = "a".repeat(32);
  const event = { id, at: now, group: "Finance", source, name: "test / inspect", state: "block",
    fields: { decisionId: id, decision: "block", server: "test", tool: "inspect", agent: "",
      authorization: "", policy: "", reason: "POLICY_DENIED" } };
  const listing = {
    meta: { ...fixture().meta, source, group: "Finance", start: "2026-12-09T00:00:00.000Z" },
    total: 1, page: 1, pageSize: 25, rows: [event], groups: ["Finance"],
    stats: { allowed: 0, blocked: 1 }, summaries: { byDay: [{ name: "2026-12-10", value: 1 }] },
  };
  const invalid = [
    { stats: undefined }, { stats: { allowed: -1, blocked: 2 } }, { stats: { allowed: 1, blocked: 1 } },
    { stats: { allowed: 1, blocked: 0 } }, { summaries: {} },
    { summaries: { byDay: [{ name: "2026-12-08", value: 1 }] } },
    { facets: { payload: ["PRIVATE_FIXTURE"] } }, { rows: [] }, { rows: [{ ...event, group: "Other" }] },
    { rows: [{ ...event, fields: { ...event.fields, decisionId: "bad" } }] },
    { rows: [{ ...event, fields: { ...event.fields, reason: "OTHER" } }] },
    { meta: { ...listing.meta, source: "Wrong reader" } },
    { meta: { ...listing.meta, days: 30 } }, { selected: event },
  ];
  let body = listing;
  t.mock.method(globalThis, "fetch", () => Response.json(body, { headers }));
  const options = { env: gateway, query: { group: "Finance", days: "1", reason: "POLICY_DENIED" } };
  for (const change of invalid) {
    body = { ...listing, ...change };
    await assert.rejects(read("analytics", options), fault(503, "INVALID_CONTRACT"));
  }
  body = listing;
  assert.deepEqual((await read("analytics", options)).rows, [event]);
});

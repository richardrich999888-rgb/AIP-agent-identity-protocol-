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
  return live(req, api, new URLSearchParams(), { ...env, ...options.env });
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

test("all 32 demo-only screens preserve the authenticated archive reader's unsupported-view status", async (t) => {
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

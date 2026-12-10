import assert from "node:assert/strict";
import test from "node:test";
import { tsImport } from "tsx/esm/api";

const { live } = await tsImport("../src/server/live.ts", import.meta.url);
const tenant = "reader-test-tenant";
const env = {
  VANIAN_API_ORIGIN: "https://reader.invalid",
  VANIAN_API_TOKEN: "synthetic-test-token",
  VANIAN_LIVE_MEMBERS: JSON.stringify({ operator: { tenant, role: "Analyst" } }),
};

function readFrom(t, body) {
  t.mock.method(globalThis, "fetch", async () =>
    new Response(body, { headers: { "X-Vanian-Tenant": tenant } }),
  );
  const request = new Request("https://console.invalid/api/snifferdog/events", {
    headers: { "oai-authenticated-user-id": "operator" },
  });
  return live(request, "snifferdog/events", new URLSearchParams(), env);
}

test("a complete response containing truncated JSON reports an invalid contract", async (t) => {
  await assert.rejects(readFrom(t, '{"rows":['), {
    status: 502,
    code: "INVALID_CONTRACT",
  });
});

test("a body stream interrupted after headers reports an offline reader", async (t) => {
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"rows":['));
    },
    pull(controller) {
      controller.error(new Error("Test connection interrupted"));
    },
  });
  await assert.rejects(readFrom(t, body), { status: 503, code: "SOURCE_OFFLINE" });
});

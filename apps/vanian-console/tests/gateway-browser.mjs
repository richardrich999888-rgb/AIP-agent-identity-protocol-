import assert from "node:assert/strict";
import { chromium } from "@playwright/test";
import { testSite } from "./support/site.mjs";

// Launched by the gateway traffic harness with a fresh authenticated HTTPS reader.
const origin = process.env.VANIAN_TEST_GATEWAY;
const token = process.env.VANIAN_TEST_TOKEN;
const agent = process.env.VANIAN_TEST_AGENT;
assert.ok(
  origin && token && agent,
  "run deploy/gateway/demo.sh --console-test <console path>",
);
const subject = "enrolled-auditor";
const site = await testSite({
  bindings: {
    VANIAN_GATEWAY_ORIGIN: origin,
    VANIAN_GATEWAY_TOKEN: token,
    VANIAN_LIVE_MEMBERS: JSON.stringify({
      [subject]: { tenant: "gateway-test", role: "Auditor" },
    }),
  },
  outboundService: async (req) => {
    if (new URL(req.url).origin !== origin)
      return new Response(null, { status: 403 });
    const response = await fetch(req.url, {
      headers: Object.fromEntries(req.headers),
      redirect: "manual",
    });
    return new Response(await response.text(), {
      status: response.status,
      headers: Object.fromEntries(response.headers),
    });
  },
});
let browser;
try {
  browser = await chromium.launch({
    executablePath: process.env.VANIAN_CHROMIUM,
  });
  const page = await browser.newPage({
    extraHTTPHeaders: { "oai-authenticated-user-id": subject },
  });
  const checks = [
    ["identity-authorization", "echo / echo"],
    ["evidence-audit", "Verified"],
    ["mcp-servers", "echo"],
    ["ai-agents", agent],
    ["agent-inventory", agent],
    ["policies", "Policy v1"],
    ["alerts", "POLICY_DENIED"],
  ];
  for (const [screen, expected] of checks) {
    await page.goto(site.url + "/" + screen + "?mode=live&size=100");
    await page
      .locator("tbody tr")
      .filter({ hasText: expected })
      .first()
      .waitFor({ timeout: 20000 });
    const source = page.getByText("VANIAN Gateway", { exact: true }).first();
    try {
      await source.waitFor({ timeout: 10000 });
    } catch (err) {
      throw new Error(
        screen +
          " did not show gateway provenance: " +
          (await page.locator("main").innerText()).slice(-3500),
        { cause: err },
      );
    }
    console.log(
      JSON.stringify({
        screen,
        verifiedRows: await page.locator("tbody tr").count(),
      }),
    );
    if (screen === "mcp-servers") {
      await page
        .getByRole("button", { name: "Tools and scans", exact: true })
        .click();
      await page
        .locator("tbody tr")
        .filter({ hasText: "findings" })
        .first()
        .waitFor();
      assert.ok(
        await page
          .locator("tbody tr")
          .first()
          .innerText()
          .then((s) => s.includes("echo")),
      );
    }
  }
  await page.setExtraHTTPHeaders({
    "oai-authenticated-user-id": "unprovisioned",
  });
  await page.goto(site.url + "/alerts?mode=live");
  await page.getByText("Live telemetry unavailable", { exact: true }).waitFor();
  assert.equal(await page.locator("tbody tr").count(), 0);
} finally {
  await browser?.close();
  await site.mf.dispose();
}

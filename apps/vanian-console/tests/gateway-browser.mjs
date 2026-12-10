import assert from "node:assert/strict";
import { json } from "node:stream/consumers";
import { chromium, expect } from "@playwright/test";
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
function waitForRead(page, api, id = null, search = null) {
  return page.waitForResponse((response) => {
    const url = new URL(response.url());
    return (
      response.request().method() === "GET" &&
      url.pathname === "/api/" + api &&
      url.searchParams.get("mode") === "live" &&
      url.searchParams.get("id") === id &&
      url.searchParams.get("q") === search
    );
  });
}

async function inspectRecord(page, api, row) {
  const tableRow = page.locator("tbody tr").first();
  await expect(tableRow).toHaveAttribute("aria-label", "Inspect " + row.name);
  const [details] = await Promise.all([
    waitForRead(page, api, row.id),
    tableRow.press("Enter"),
  ]);
  assert.equal(details.status(), 200);
  const selected = (await details.json()).selected;
  assert.equal(selected.id, row.id);
  const drawer = page.getByRole("dialog");
  await expect(
    drawer.getByRole("heading", { name: selected.name, exact: true }),
  ).toBeVisible();
  await expect(drawer.locator(".detail-hero")).toContainText(selected.id);

  const [download, freshRead] = await Promise.all([
    page.waitForEvent("download"),
    waitForRead(page, api, row.id),
    drawer
      .getByRole("button", { name: "Export record metadata", exact: true })
      .click(),
  ]);
  assert.equal(freshRead.status(), 200);
  const fresh = await freshRead.json();
  const payload = await json(await download.createReadStream());
  assert.equal(payload.mode, "live");
  assert.equal(payload.source, fresh.selected.source);
  assert.equal(payload.processedAt, fresh.meta.processedAt);
  assert.equal(payload.record.id, row.id);
  assert.deepEqual(Object.keys(payload.record).sort(), [
    "at",
    "fields",
    "group",
    "id",
    "state",
  ]);
  for (const [name, digest] of Object.entries(payload.record.fields)) {
    assert.ok(
      ["digest", "archiveSha256", "chainHead", "fingerprint"].includes(name),
    );
    assert.equal(digest, fresh.selected.fields[name]);
    assert.match(digest, /^(?:sha256:)?[a-f0-9]{64}$/i);
  }
  await drawer.getByRole("button", { name: "Close dialog" }).click();
  await expect(drawer).toHaveCount(0);
}

async function searchAndRestore(page, api, initial) {
  const missing = "synthetic-no-matching-gateway-record";
  const [filtered] = await Promise.all([
    waitForRead(page, api, null, missing),
    page.getByRole("textbox", { name: "Search records" }).fill(missing),
  ]);
  assert.equal(filtered.status(), 200);
  assert.equal((await filtered.json()).total, 0);
  await expect(page.locator("tbody tr")).toHaveCount(0);
  const [restored] = await Promise.all([
    waitForRead(page, api),
    page.getByRole("button", { name: "Clear filters", exact: true }).click(),
  ]);
  assert.equal(restored.status(), 200);
  assert.deepEqual(
    (await restored.json()).rows.map((row) => row.id),
    initial.rows.map((row) => row.id),
  );
  await expect(page.locator("tbody tr")).toHaveCount(initial.rows.length);
}

try {
  browser = await chromium.launch({
    executablePath: process.env.VANIAN_CHROMIUM,
  });
  const page = await browser.newPage({
    extraHTTPHeaders: { "oai-authenticated-user-id": subject },
  });
  const checks = [
    ["identity-authorization", "identity", "echo / echo"],
    ["evidence-audit", "evidence", "Verified"],
    ["mcp-servers", "discovery/mcp", "echo"],
    ["ai-agents", "discovery/agents", agent],
    ["agent-inventory", "discovery/inventory", agent],
    ["policies", "policies", "Policy v1"],
    ["alerts", "alerts", "POLICY_DENIED"],
  ];
  for (const [screen, api, expected] of checks) {
    const [response] = await Promise.all([
      waitForRead(page, api),
      page.goto(site.url + "/" + screen + "?mode=live&size=100"),
    ]);
    assert.equal(response.status(), 200);
    const list = await response.json();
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
    await inspectRecord(page, api, list.rows[0]);
    await searchAndRestore(page, api, list);
    console.log(
      JSON.stringify({
        screen,
        verifiedRows: await page.locator("tbody tr").count(),
        verifiedRecordControls: [
          "open",
          "export metadata",
          "close",
          "search",
          "clear filters",
        ],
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
      await page.getByRole("button", { name: "Servers", exact: true }).click();
      await expect(
        page.getByRole("button", { name: "Servers", exact: true }),
      ).toHaveAttribute("aria-pressed", "true");
      await expect(page.locator("tbody tr").first()).toHaveAttribute(
        "aria-label",
        "Inspect " + list.rows[0].name,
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

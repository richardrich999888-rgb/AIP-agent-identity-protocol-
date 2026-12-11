import assert from "node:assert/strict";
import { json, text } from "node:stream/consumers";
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
function waitForRead(page, api, id = null, search = null, filters = {}) {
  return page.waitForResponse((response) => {
    const url = new URL(response.url());
    return (
      response.request().method() === "GET" &&
      url.pathname === "/api/" + api &&
      url.searchParams.get("mode") === "live" &&
      url.searchParams.get("id") === id &&
      url.searchParams.get("q") === search &&
      Object.entries(filters).every(
        ([key, value]) => url.searchParams.get(key) === value,
      )
    );
  });
}

async function checkVisibleRows(page, list) {
  assert.equal(list.meta.mode, "live");
  assert.equal(list.meta.role, "Auditor");
  assert.equal(list.meta.group, "Engineering");
  assert.equal(list.meta.days, 7);
  assert.equal(list.rows.length, list.total);
  assert.ok(list.total > 0);
  const rows = page.locator(".table-shell tbody tr");
  await expect(rows).toHaveCount(list.total);
  assert.deepEqual(
    await rows.evaluateAll((items) =>
      items.map((item) => item.getAttribute("aria-label")),
    ),
    list.rows.map((row) => "Inspect " + row.name),
  );
}

async function checkCsv(page, api, list) {
  const [download, response] = await Promise.all([
    page.waitForEvent("download"),
    waitForRead(page, api),
    page.getByRole("button", { name: "Export CSV", exact: true }).click(),
  ]);
  assert.equal(response.status(), 200);
  const fresh = await response.json();
  assert.equal(fresh.total, list.total);
  const lines = (await text(await download.createReadStream()))
    .trimEnd()
    .split("\r\n");
  assert.equal(lines.length, fresh.total + 1);
  for (const line of lines.slice(1)) {
    assert.ok(
      line.startsWith(
        `"live","VANIAN Gateway","${fresh.meta.asOf}","${fresh.meta.processedAt}",`,
      ),
    );
  }
}

async function checkReadOnly(page, url) {
  const write = await page.request.post(url, {
    headers: { "oai-authenticated-user-id": subject },
    data: {},
  });
  assert.equal(write.status(), 409);
  assert.equal((await write.json()).error.code, "CAPABILITY_UNAVAILABLE");
  const denied = await page.request.get(url, {
    headers: { "oai-authenticated-user-id": "unprovisioned" },
  });
  assert.equal(denied.status(), 403);
  const body = await denied.json();
  assert.deepEqual(Object.keys(body), ["error"]);
  assert.equal(body.error.code, "ACCESS_DENIED");
}

async function checkBreakdown(page, api, list, key, summary) {
  const bucket = list.summaries[summary][0];
  const bar = page.locator(".bars button").filter({
    has: page.getByText(bucket.name, { exact: true }),
  });
  await expect(bar.locator("strong")).toHaveText(String(bucket.value));
  const [response] = await Promise.all([
    waitForRead(page, api, null, null, { [key]: bucket.name }),
    bar.click(),
  ]);
  assert.equal(response.status(), 200);
  const filtered = await response.json();
  assert.equal(filtered.total, bucket.value);
  assert.deepEqual(
    filtered.rows,
    list.rows.filter(
      (row) =>
        (key === "day" ? row.at.slice(0, 10) : row.fields[key]) === bucket.name,
    ),
  );
  await checkVisibleRows(page, filtered);
  const [cleared] = await Promise.all([
    waitForRead(page, api),
    page
      .locator(".table-shell")
      .getByRole("button", { name: "Clear", exact: true })
      .click(),
  ]);
  assert.equal(new URL(cleared.url()).searchParams.has(key), false);
  assert.deepEqual((await cleared.json()).rows, list.rows);
  await checkVisibleRows(page, list);
}

async function followRecord(page, label, api, filters) {
  await page.locator(".table-shell tbody tr").first().click();
  const [response] = await Promise.all([
    waitForRead(page, api, null, null, filters),
    page
      .getByRole("dialog")
      .getByRole("button", { name: label, exact: true })
      .click(),
  ]);
  assert.equal(response.status(), 200);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const list = await response.json();
  await checkVisibleRows(page, list);
  for (const [key, value] of Object.entries(filters)) {
    assert.equal(new URL(page.url()).searchParams.get(key), value);
    if (key !== "view")
      assert.ok(list.rows.every((row) => row.fields[key] === value));
  }
  console.log(JSON.stringify({ link: label, matched: list.total }));
  return list;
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
    ["analytics", "analytics", null, "day", "byDay"],
    ["risk-analysis", "analytics/risk-analysis", null, "reason", "byReason"],
    ["ai-adoption", "analytics/ai-adoption", null, "agent", "byAgent"],
    ["audit-trails", "audit", null, "phase", "byPhase"],
    ["integrations", "integrations", null],
    ["settings", "settings", null],
  ];
  for (const [screen, api, expected, key, summary] of checks) {
    const [response] = await Promise.all([
      waitForRead(page, api),
      page.goto(
        site.url +
          "/" +
          screen +
          "?mode=live&size=100&group=Engineering&days=7",
      ),
    ]);
    assert.equal(response.status(), 200);
    const list = await response.json();
    await checkVisibleRows(page, list);
    await checkReadOnly(page, response.url());
    if (expected)
      await expect(page.locator(".table-shell tbody")).toContainText(expected);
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
    await checkCsv(page, api, list);
    if (summary) await checkBreakdown(page, api, list, key, summary);
    const first = list.rows[0];
    if (screen === "settings") {
      const command = page.getByRole("button", {
        name: "Command view",
        exact: true,
      });
      await command.click();
      await expect(command).toHaveAttribute("aria-pressed", "true");
      await command.click();
      await expect(command).toHaveAttribute("aria-pressed", "false");
      await page
        .getByRole("button", { name: "View active policy", exact: true })
        .click();
      const drawer = page.getByRole("dialog");
      await expect(drawer.locator(".detail-hero")).toContainText(first.id);
      await drawer.getByRole("button", { name: "Close dialog" }).click();
    }
    if (screen === "integrations") {
      for (const label of [
        "Connector setup guide",
        "Sensor installation guide",
      ]) {
        const href = await page
          .getByRole("link", { name: label, exact: true })
          .getAttribute("href");
        assert.ok(href.startsWith("/runbooks/"));
        const guide = await page.request.get(site.url + href);
        assert.equal(guide.status(), 200);
        assert.ok((await guide.body()).length > 0);
      }
      for (const [label, view] of [
        ["Open MCP servers", "servers"],
        ["View tools and scans", "tools"],
      ]) {
        const [opened] = await Promise.all([
          waitForRead(page, "discovery/mcp", null, null, { view }),
          page.getByRole("button", { name: label, exact: true }).click(),
        ]);
        assert.equal(opened.status(), 200);
        const result = await opened.json();
        await checkVisibleRows(page, result);
        if (view === "tools") {
          assert.equal(result.rows[0].fields.scan, "findings");
          await expect(page.locator(".table-shell tbody")).toContainText(
            "findings",
          );
        } else {
          assert.equal(result.rows[0].id, first.id);
        }
        const [restored] = await Promise.all([
          waitForRead(page, api),
          page.goBack(),
        ]);
        await checkVisibleRows(page, await restored.json());
      }
    }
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
          "export CSV",
        ],
        breakdown: summary,
        stats: list.stats,
        denied: ["unenrolled read", "live write"],
      }),
    );
    if (screen === "alerts") {
      const filter = { decisionId: first.fields.decisionId };
      await followRecord(page, "Open decision", "identity", filter);
      await followRecord(page, "View audit trail", "audit", filter);
    }
    if (screen === "ai-agents")
      await followRecord(page, "View agent decisions", "identity", {
        agent: first.id,
      });
    if (screen === "settings")
      await followRecord(page, "View policy decisions", "identity", {
        policy: first.fields.digest,
      });
    if (screen === "integrations") {
      const tools = await followRecord(
        page,
        "View server tools",
        "discovery/mcp",
        {
          view: "tools",
          server: first.id,
        },
      );
      await followRecord(page, "View tool decisions", "identity", {
        server: first.id,
        tool: tools.rows[0].name,
      });
    }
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

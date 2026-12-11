import { test as base, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { testSite } from "../support/site.mjs";
import type { Bundle } from "../../src/types";

const test = base.extend<{}, { instance: { url: string } }>({
  instance: [
    async ({}, use) => {
      const site = await testSite();
      try {
        await use(site);
      } finally {
        await site.mf.dispose();
      }
    },
    { scope: "worker" },
  ],
});

test("record filters can collapse and an empty search clears inside the same tools tab", async ({
  page,
  instance,
}) => {
  await page.goto(instance.url + "/mcp-servers?tab=Tools&group=Finance");
  const search = page.getByRole("textbox", { name: "Search records" });
  await expect(
    page.getByRole("heading", { name: /Governed tools/ }),
  ).toBeVisible();
  const filters = page.getByRole("button", { name: /^Filters/ });
  await filters.click();
  const status = page.getByRole("combobox", { name: "Status", exact: true });
  await status.selectOption({ index: 1 });
  await expect(page.locator(".filter-strip")).toBeVisible();
  await filters.click();
  await expect(page.locator(".filter-strip")).toBeHidden();
  await filters.click();
  await expect(status).toBeVisible();
  await search.fill("no-such-fixture-tool-19342");
  await page
    .getByRole("button", { name: "Clear filters", exact: true })
    .click();
  await expect(search).toHaveValue("");
  await expect(page.locator(".table-shell tbody tr").first()).toBeVisible();
  await expect(
    page.getByRole("heading", { name: /Governed tools/ }),
  ).toBeVisible();
  const params = new URL(page.url()).searchParams;
  expect(params.get("tab")).toBe("Tools");
  expect(params.get("group")).toBe("Finance");
  expect(params.has("state")).toBe(false);
});

test("cost allocation drills into the exact dimension on the originating screen", async ({
  page,
  instance,
}) => {
  await page.goto(instance.url + "/token-usage?group=Finance&days=7");
  const dimension = page.getByRole("combobox", { name: "Cost dimension" });
  await dimension.selectOption("Provider");
  const chart = page.locator("section.card").filter({
    has: page.getByRole("heading", { name: "Cost allocation", exact: true }),
  });
  const mark = chart.locator(".bars button").first();
  const provider = await mark.locator("span").innerText();
  await mark.press("Enter");
  await expect(
    page.getByRole("combobox", { name: "Provider", exact: true }),
  ).toHaveValue(provider);
  await expect(dimension).toHaveValue("Provider");
  const url = new URL(page.url());
  expect(url.pathname).toBe("/token-usage");
  expect(url.searchParams.has("q")).toBe(false);
  expect(url.searchParams.get("group")).toBe("Finance");
  const bundle = await (
    await page.request.get(instance.url + "/api/finops/tokens" + url.search)
  ).json();
  expect(bundle.rows.length).toBeGreaterThan(0);
  expect(
    bundle.rows.every(
      (r: { fields: { provider: string } }) => r.fields.provider === provider,
    ),
  ).toBe(true);
  await expect(page.locator(".count-tag")).toHaveText(
    bundle.total.toLocaleString("en-US"),
  );
});

test("one-day analytics drill-down preserves both the two-hour period and its guardrail", async ({
  page,
  instance,
}) => {
  await page.goto(instance.url + "/data-analytics?days=1");
  const chart = page.getByRole("group", {
    name: "AI interactions and attributed agent executions by time period",
  });
  const mark = chart
    .getByRole("button", { name: / · [1-9][0-9,]* interactions\. Open events/ })
    .first();
  const label = (await mark.getAttribute("aria-label"))!;
  const count = label.match(/ · ([0-9,]+) interactions/)![1];
  await mark.press("Space");
  await expect(
    page.getByRole("heading", { name: "Runtime Activity", level: 1 }),
  ).toBeVisible();
  await expect(page.locator(".count-tag")).toHaveText(count);
  const params = new URL(page.url()).searchParams;
  expect(params.get("guardrail")).toBe("Data Protection");
  expect(params.get("bucket")).toMatch(/T\d\d:00:00\.000Z$/);
  await page.getByRole("button", { name: "Clear", exact: true }).click();
  await expect(
    page.getByRole("combobox", { name: "Two-hour period (UTC)" }),
  ).toBeHidden();
  expect(new URL(page.url()).searchParams.has("bucket")).toBe(false);
});

test("changing the synthetic sample during a treatment request discards the superseded output", async ({
  page,
  instance,
}) => {
  await page.goto(instance.url + "/data-protection");
  let release!: () => void;
  const wait = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/api/protection/data/test?**", async (route) => {
    const response = await route.fetch();
    await wait;
    await route.fulfill({ response });
  });
  const started = page.waitForRequest(
    (req) => new URL(req.url()).pathname === "/api/protection/data/test",
  );
  const run = page.getByRole("button", { name: "Test treatment" });
  await run.click();
  await started;
  await page
    .getByRole("combobox", { name: "Test sample" })
    .selectOption("Public summary");
  release();
  await expect(run).toBeEnabled();
  await expect(page.locator("blockquote")).toHaveCount(0);
  await run.click();
  await expect(page.locator("blockquote")).toHaveText(
    "The public policy summary is ready.",
  );
});

test("onboarding links to the pinned operator guides and opens verification within the selection", async ({
  page,
  context,
  instance,
}) => {
  await context.route(
    (url) => url.origin !== instance.url,
    (route) => route.abort(),
  );
  await page.goto(instance.url + "/integrations?group=Finance&days=7");
  const root = "/runbooks/971fb77cdcb66abbef397c173d182b7117fa335f/";
  for (const [label, path, instruction, digest] of [
    [
      "Connector setup guide",
      "connector-setup.txt",
      "node bridge/service.mjs /etc/vanian/reader.json",
      "14c089455d5e01dc44b71ef7e6a2abf5fd555ec4c7d47ec4219aa49e2399c7c3",
    ],
    [
      "Sensor installation guide",
      "sensor-installation.txt",
      "sudo apt install ./vanian-snifferdog-agent_amd64.deb",
      "e5a09baddf91f0adc4c821b82c41bced4fda6eef3b642f611bb3d8829e665f21",
    ],
  ]) {
    const guide = page.getByRole("link", { name: label, exact: true });
    await expect(guide).toHaveAttribute("href", root + path);
    const opened = context.waitForEvent("page");
    await guide.click();
    const guidePage = await opened;
    await expect(guidePage).toHaveURL(instance.url + root + path);
    await expect(guidePage.locator("body")).toContainText(instruction);
    const bytes = await (await page.request.get(guidePage.url())).body();
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(digest);
    await guidePage.close();
  }
  await page.getByRole("button", { name: "Verify evidence" }).click();
  await expect(
    page.getByRole("heading", { name: "Verification", level: 1 }),
  ).toBeVisible();
  const url = new URL(page.url());
  expect(url.searchParams.get("group")).toBe("Finance");
  expect(url.searchParams.get("days")).toBe("7");
});

test("baseline downloads every scoped runtime reference with provenance and refuses a failed or mismatched reader", async ({
  page,
  instance,
}) => {
  await page.goto(instance.url + "/integrations?group=Finance&days=30");
  const capture = page.getByRole("button", { name: "Download baseline" });
  const pending = page.waitForEvent("download");
  await capture.click();
  const download = await pending;
  expect(download.suggestedFilename()).toBe(
    "vanian-demo-runtime-baseline.json",
  );
  const baseline = JSON.parse(await readFile((await download.path())!, "utf8"));
  const query = new URLSearchParams({
    mode: "demo",
    group: "Finance",
    days: "30",
    size: "100",
  });
  const expected = [];
  let total = 0;
  for (let n = 1; ; n++) {
    query.set("page", String(n));
    const response = await page.request.get(
      instance.url + "/api/runtime?" + query,
    );
    expect(response.ok()).toBe(true);
    const data: Bundle = await response.json();
    if (n === 1) {
      total = data.total;
      expect(baseline.provenance).toEqual({
        ...data.meta,
        processedAt: expect.any(String),
      });
      expect(Date.parse(baseline.provenance.processedAt)).toBeLessThanOrEqual(
        Date.parse(baseline.capturedAt),
      );
    }
    expected.push(
      ...data.rows.map(({ id, at, group, source, state }) => ({
        id,
        at,
        group,
        source,
        state,
      })),
    );
    if (n * data.pageSize >= total) break;
  }
  expect(total).toBeGreaterThan(100);
  expect(baseline.recordCount).toBe(total);
  expect(baseline.records).toEqual(expected);
  expect(
    baseline.records.every((r: { group: string }) => r.group === "Finance"),
  ).toBe(true);

  let unexpectedDownloads = 0;
  page.on("download", () => unexpectedDownloads++);
  await page.route("**/api/runtime?**", async (route) => {
    const data: Bundle = await (await route.fetch()).json();
    await route.fulfill({
      json: { ...data, meta: { ...data.meta, group: "Research" } },
    });
  });
  await capture.click();
  await expect(page.getByRole("alert")).toContainText(/scope|selection/i);
  await page.unroute("**/api/runtime?**");
  await page.route("**/api/runtime?**", (route) =>
    route.fulfill({
      status: 503,
      json: { error: { message: "Runtime reader unavailable." } },
    }),
  );
  await capture.click();
  await expect(page.getByRole("alert")).toContainText(
    "Runtime reader unavailable.",
  );
  expect(unexpectedDownloads).toBe(0);
});

test("CSV exports the complete selection and refuses a repeated source page", async ({
  page,
  instance,
}) => {
  await page.goto(instance.url + "/runtime-activity?days=30");
  const action = page.getByRole("button", { name: "Export CSV" });
  const first = await (
    await page.request.get(
      instance.url + "/api/runtime?days=30&size=100&page=1",
    )
  ).json();
  expect(first.total).toBeGreaterThan(100);
  const pending = page.waitForEvent("download");
  await action.click();
  const download = await pending;
  const content = await readFile((await download.path())!, "utf8");
  expect(content.trim().split(/\r?\n/)).toHaveLength(first.total + 1);
  expect(download.suggestedFilename()).toBe("vanian-demo-runtime-activity.csv");

  let downloads = 0;
  page.on("download", () => {
    downloads++;
  });
  await page.route("**/api/runtime?**", async (route) => {
    const params = new URL(route.request().url()).searchParams;
    if (params.get("size") === "100" && params.get("page") === "2") {
      await route.fulfill({ json: { ...first, page: 2 } });
    } else {
      await route.continue();
    }
  });
  await action.click();
  await expect(
    page.getByText(
      "The source returned duplicate records. Refresh and export again.",
    ),
  ).toBeVisible();
  expect(downloads).toBe(0);
});

import { expect, test as base, type Page } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createReader } from "../../bridge/service.mjs";
import { pages, bySlug } from "../../src/navigation";
import type { PageDef } from "../../src/types";
import { testSite } from "../support/site.mjs";
import { connectedSite } from "../support/connected.mjs";

const subject = "control-matrix-operator";
const tenant = "control-matrix-tenant";
const archiveScreens = [
  "home",
  "security-posture",
  "sniffer-dog",
  "runtime-activity",
  "attribution",
  "agent-lineage",
  "verification",
];
const gatewayScreens = [
  "mcp-servers",
  "ai-agents",
  "agent-inventory",
  "alerts",
  "policies",
  "identity-authorization",
  "evidence-audit",
  "analytics",
  "risk-analysis",
  "ai-adoption",
  "audit-trails",
  "integrations",
  "settings",
];
const connectedScreens = new Set([...archiveScreens, ...gatewayScreens]);

// Exercise the built Worker and archive reader with a provisioned operator and
// no signed archives. The gateway is deliberately offline for this matrix.
// Real gateway traffic is qualified separately by tests/gateway-browser.mjs.
const test = base.extend<{}, { site: { url: string } }>({
  site: [
    async ({}, use) => {
      const token = randomBytes(32).toString("hex");
      const reader = createReader(
        {
          tenant,
          group: "Engineering",
          members: { [subject]: "Administrator" },
          sourceClassification: "customer-runtime",
        },
        token,
      );
      const site = await testSite({
        bindings: {
          VANIAN_API_ORIGIN: "https://archive.invalid",
          VANIAN_API_TOKEN: token,
          VANIAN_GATEWAY_ORIGIN: "https://gateway.invalid",
          VANIAN_GATEWAY_TOKEN: token,
          VANIAN_LIVE_MEMBERS: JSON.stringify({
            [subject]: { tenant, role: "Administrator" },
          }),
        },
        outboundService: async (request: Request) => {
          const origin = new URL(request.url).origin;
          if (origin === "https://gateway.invalid")
            return new Response(null, { status: 503 });
          if (origin !== "https://archive.invalid")
            return new Response(null, { status: 403 });
          const result = await reader(request);
          return new Response(await result.text(), {
            status: result.status,
            headers: result.headers,
          });
        },
      });
      try {
        await use(site);
      } finally {
        await site.mf.dispose();
      }
    },
    { scope: "worker" },
  ],
});

async function navigate(page: Page, origin: string, def: PageDef) {
  await page.goto(origin + (def.slug === "home" ? "/alerts" : "/home"));
  await expect(page.locator(".mode-row .source-line")).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Primary navigation" });
  const group = nav.getByRole("button", { name: def.section, exact: true });
  if ((await group.getAttribute("aria-expanded")) === "false")
    await group.click();
  const link = group
    .locator("..")
    .getByRole("link", { name: def.title, exact: true });
  await link.click();
  await expect(link).toHaveAttribute("aria-current", "page");
  await expect(page).toHaveURL((url) => url.pathname === "/" + def.slug);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    def.slug === "home" ? "Security overview" : def.title,
  );
  await expect(page.locator(".mode-row .source-line")).toBeVisible();
}

async function checkDemo(page: Page, def: PageDef) {
  if (def.slug === "home") {
    await page.getByRole("button", { name: "Review security posture" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Security Posture",
    );
    await expect(
      page.getByRole("heading", { name: /Exposure findings/ }),
    ).toBeVisible();
    return;
  }
  if (def.slug === "policies") {
    await page
      .getByRole("button", { name: "Create policy", exact: true })
      .click();
    const dialog = page.getByRole("dialog", { name: "Create policy" });
    await expect(
      dialog.getByLabel("Policy name", { exact: true }),
    ).toBeVisible();
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    return;
  }

  const table = page.locator(".table-shell");
  const response = await page.request.get(
    new URL("/api/" + def.api + "?mode=demo", page.url()).href,
  );
  expect(response.ok()).toBeTruthy();
  const bundle = await response.json();
  expect(bundle.meta.mode).toBe("demo");
  await expect(table.locator("tbody tr")).toHaveCount(bundle.rows.length);
  await expect(
    table.getByRole("button", { name: "Previous page" }),
  ).toBeDisabled();
  const next = table.getByRole("button", { name: "Next page" });
  if (bundle.total > bundle.pageSize) {
    const first = table.locator("tbody tr").first();
    const previousName = await first.getAttribute("aria-label");
    await next.click();
    await expect(page).toHaveURL((url) => url.searchParams.get("page") === "2");
    const pageTwo = await page.request.get(
      new URL("/api/" + def.api + "?mode=demo&page=2", page.url()).href,
    );
    await expect(first).toHaveAttribute(
      "aria-label",
      "Inspect " + (await pageTwo.json()).rows[0].name,
    );
    await table.getByRole("button", { name: "Previous page" }).click();
    await expect(first).toHaveAttribute("aria-label", previousName!);
  } else {
    await expect(next).toBeDisabled();
  }
  if (bundle.rows.length) {
    const row = table.locator("tbody tr").first();
    await row.click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: bundle.rows[0].name, exact: true }),
    ).toBeVisible();
    await dialog.getByRole("button", { name: "Evidence", exact: true }).click();
    await expect(
      dialog.getByRole("heading", { name: "Evidence chain" }),
    ).toBeVisible();
    await dialog.getByRole("button", { name: "Close dialog" }).click();
    await expect(dialog).toHaveCount(0);

    const headers = table.getByRole("columnheader");
    const count = await headers.count();
    for (let index = 0; index < count; index++) {
      const header = headers.nth(index);
      await header.getByRole("button").click();
      await expect(header).toHaveAttribute("aria-sort", "ascending");
      const order = new URL(page.url()).searchParams;
      const sorted = await page.request.get(
        new URL("/api/" + def.api + "?" + order, page.url()).href,
      );
      await expect(row).toHaveAttribute(
        "aria-label",
        "Inspect " + (await sorted.json()).rows[0].name,
      );
    }
    const last = headers.last();
    await last.getByRole("button").click();
    await expect(last).toHaveAttribute("aria-sort", "descending");
    const filters = table.getByRole("button", { name: /^Filters/ });
    if (await filters.count()) {
      await filters.click();
      await expect(table.locator(".filter-strip select").first()).toBeVisible();
      await filters.click();
      await expect(table.locator(".filter-strip")).toHaveCount(0);
    }
    const search = table.getByRole("textbox", { name: "Search records" });
    await search.fill(bundle.rows[0].id);
    await expect(page).toHaveURL(
      (url) => url.searchParams.get("q") === bundle.rows[0].id,
    );
    await expect(
      table
        .getByRole("row", {
          name: "Inspect " + bundle.rows[0].name,
          exact: true,
        })
        .first(),
    ).toBeVisible();
    const downloaded = page.waitForEvent("download");
    await table.getByRole("button", { name: "Export CSV" }).click();
    const selectedCsv = await downloaded;
    const records = await readFile((await selectedCsv.path())!, "utf8");
    expect(records).toContain(
      '"demo","' + bundle.rows[0].source.replaceAll('"', '""') + '"',
    );
  }
  // Restrict the export to an empty search, so the CSV must contain only the
  // header even for a route with thousands of records in the full window.
  await table
    .getByRole("textbox", { name: "Search records" })
    .fill("no-match-control-5741");
  await expect(
    table.getByRole("heading", { name: "No matching records" }),
  ).toBeVisible();
  await expect(page).toHaveURL(
    (url) => url.searchParams.get("q") === "no-match-control-5741",
  );
  const download = page.waitForEvent("download");
  await table.getByRole("button", { name: "Export CSV" }).click();
  const csv = await download;
  expect(csv.suggestedFilename()).toBe("vanian-demo-" + def.slug + ".csv");
  expect(
    (await readFile((await csv.path())!, "utf8")).trimEnd().split(/\r?\n/),
  ).toEqual([
    expect.stringMatching(
      /^"Mode","Source","Snapshot UTC","Processed UTC","Processing status",/,
    ),
  ]);
  await table
    .getByRole("button", { name: "Clear filters", exact: true })
    .click();
  await expect(page).toHaveURL((url) => !url.searchParams.has("q"));
  await expect(table.locator("tbody tr")).toHaveCount(bundle.rows.length);
}

for (const def of pages) {
  test(`screen controls • ${def.slug} • Demo and Live`, async ({
    page,
    site,
  }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": subject });
    await navigate(page, site.url, def);
    await checkDemo(page, def);
    const route = new URL("/" + def.slug + "?mode=live", site.url);
    const liveRead = () =>
      page.waitForResponse((response) => {
        const url = new URL(response.url());
        return (
          url.pathname === "/api/" + def.api &&
          url.searchParams.get("mode") === "live"
        );
      });
    const initial = liveRead();
    await page.goto(route.href);
    const connected = connectedScreens.has(def.slug);
    expect((await initial).status()).toBe(connected ? 503 : 501);
    const panel = page.locator(".error-panel");
    await expect(panel.getByRole("heading")).toHaveText(
      connected ? "Live telemetry unavailable" : "Live view not supported",
    );
    await expect(page.locator(".table-shell, .kpi, .policy-row")).toHaveCount(
      0,
    );
    const retry = panel.getByRole("button", { name: "Retry", exact: true });
    if (connected) {
      const nextRead = liveRead();
      await retry.click();
      expect((await nextRead).status()).toBe(503);
      await expect(panel).toBeVisible();
      await expect(page.locator(".table-shell, .kpi, .policy-row")).toHaveCount(
        0,
      );
    } else {
      await expect(retry).toHaveCount(0);
    }
    await panel.getByRole("button", { name: "Open demo workspace" }).click();
    await expect(page).toHaveURL(
      (url) =>
        url.pathname === route.pathname &&
        url.searchParams.get("mode") === "demo",
    );
    await expect(page.locator(".mode-row .source-line")).toBeVisible();
    await expect(panel).toHaveCount(0);
    expect(errors).toEqual([]);
  });
}

const native = base.extend<{}, { reader: { url: string; subject: string } }>({
  reader: [
    async ({}, use) => {
      const reader = await connectedSite();
      try {
        await use(reader);
      } finally {
        await reader.close();
      }
    },
    { scope: "worker" },
  ],
});

for (const slug of archiveScreens) {
  native(
    `signed archive controls • ${slug} • read-only`,
    async ({ page, reader }) => {
      const headers = { "oai-authenticated-user-id": reader.subject };
      await page.setExtraHTTPHeaders(headers);
      const def = bySlug[slug];
      const url = new URL("/api/" + def.api + "?mode=live", reader.url);
      const list = await page.request.get(url.href, { headers });
      expect(list.status()).toBe(200);
      const bundle = await list.json();
      expect(bundle.meta.mode).toBe("live");
      expect(bundle.meta.role).toBe("Analyst");
      expect(bundle.rows.length).toBeGreaterThan(0);
      const row = bundle.rows[0];

      await page.goto(reader.url + "/" + slug + "?mode=live");
      const record = page.locator(".table-shell tbody tr").first();
      await expect(record).toHaveAttribute("aria-label", "Inspect " + row.name);
      await record.click();
      const dialog = page.getByRole("dialog");
      await expect(
        dialog.getByRole("heading", { name: row.name, exact: true }),
      ).toBeVisible();
      await dialog
        .getByRole("button", { name: "Evidence", exact: true })
        .click();
      await expect(
        dialog.getByRole("heading", { name: "Evidence chain" }),
      ).toBeVisible();
      await expect(
        dialog.getByRole("button", {
          name: /save|approve|reveal|edit policy/i,
        }),
      ).toHaveCount(0);
      const downloaded = page.waitForEvent("download");
      await dialog
        .getByRole("button", { name: "Export record metadata" })
        .click();
      const file = await downloaded;
      const exported = JSON.parse(await readFile((await file.path())!, "utf8"));
      expect(exported.mode).toBe("live");
      expect(exported.record.id).toBe(row.id);
      expect(exported.source).toBe(row.source);
      expect(Object.keys(exported.record).sort()).toEqual([
        "at",
        "fields",
        "group",
        "id",
        "state",
      ]);
      for (const [key, value] of Object.entries(exported.record.fields)) {
        expect([
          "digest",
          "archiveSha256",
          "chainHead",
          "fingerprint",
        ]).toContain(key);
        expect(value).toMatch(/^(?:sha256:)?[a-f0-9]{64}$/i);
      }
      await dialog.getByRole("button", { name: "Close dialog" }).click();
      await expect(dialog).toHaveCount(0);
      const mutation = await page.request.post(url.href, { headers, data: {} });
      expect(mutation.status()).toBe(409);
      expect((await mutation.json()).error.code).toBe("CAPABILITY_UNAVAILABLE");
    },
  );
}

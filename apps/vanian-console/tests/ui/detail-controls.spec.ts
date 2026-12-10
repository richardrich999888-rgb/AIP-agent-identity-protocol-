import { test, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { testSite } from "../support/site.mjs";

const subject = "fixture-operator";
const tenant = "fixture-tenant";

async function recordFixture() {
  let online = true;
  let supplySelected = true;
  const source = "VANIAN Gateway";
  const at = "2026-12-01T12:00:00.000Z";
  const row = {
    id: "signed-record-1",
    name: "Synthetic proof",
    at,
    source,
    state: "Verified",
    group: "Engineering",
    fields: {
      digest: "a".repeat(64),
      internalAnnotation: "private fixture annotation",
    },
  };
  const instance = await testSite({
    bindings: {
      VANIAN_API_ORIGIN: "https://fixture-reader.invalid",
      VANIAN_API_TOKEN: "synthetic-archive-token",
      VANIAN_GATEWAY_ORIGIN: "https://fixture-reader.invalid",
      VANIAN_GATEWAY_TOKEN: "synthetic-gateway-token",
      VANIAN_LIVE_MEMBERS: JSON.stringify({
        [subject]: { tenant, role: "Administrator" },
      }),
    },
    outboundService: async (request: Request) => {
      if (
        !online ||
        request.headers.get("x-vanian-tenant") !== tenant ||
        request.headers.get("x-vanian-subject") !== subject
      )
        return new Response(null, { status: 503 });
      const url = new URL(request.url);
      const body = {
        meta: {
          mode: "live",
          source,
          asOf: at,
          processedAt: at,
          status: "Verified",
          start: at,
          end: at,
          days: 1,
          group: row.group,
          role: "Administrator",
        },
        rows: [row],
        total: 1,
        page: 1,
        pageSize: 12,
        ...(supplySelected && url.searchParams.get("id") === row.id
          ? { selected: row }
          : {}),
      };
      return Response.json(body, { headers: { "X-Vanian-Tenant": tenant } });
    },
  });
  return {
    ...instance,
    online(value: boolean) {
      online = value;
    },
    selected(value: boolean) {
      supplySelected = value;
    },
  };
}

test("record export rechecks the reader and retry restores only an authorized selection", async ({
  page,
}) => {
  const fixture = await recordFixture();
  try {
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": subject });
    await page.goto(fixture.url + "/policies?mode=live");
    await page.getByRole("row").filter({ hasText: "Synthetic proof" }).click();
    const dialog = page.getByRole("dialog");
    const download = dialog.getByRole("button", {
      name: "Export record metadata",
    });
    await expect(download).toBeVisible();
    const event = page.waitForEvent("download");
    await download.click();
    const file = await event;
    const body = JSON.parse(await readFile((await file.path())!, "utf8"));
    expect(body.record.id).toBe("signed-record-1");
    expect(body.record.fields).toEqual({ digest: "a".repeat(64) });
    expect(JSON.stringify(body)).not.toContain("private fixture annotation");
    fixture.online(false);
    const extraDownloads: string[] = [];
    page.on("download", (item) =>
      extraDownloads.push(item.suggestedFilename()),
    );
    await download.click();
    await expect(dialog.getByRole("alert")).toBeVisible();
    await expect(dialog).not.toContainText("Synthetic proof");
    await expect(download).toHaveCount(0);
    fixture.online(true);
    fixture.selected(false);
    await dialog.getByRole("button", { name: "Retry record" }).click();
    await expect(dialog.getByRole("alert")).toBeVisible();
    await expect(download).toHaveCount(0);
    fixture.selected(true);
    await dialog.getByRole("button", { name: "Retry record" }).click();
    await expect(download).toBeVisible();
    expect(extraDownloads).toEqual([]);
  } finally {
    await page.goto("about:blank");
    await fixture.mf.dispose();
  }
});

test("Follow withdraws the previous snapshot after the source stops and Retry rereads it", async ({
  page,
}) => {
  const fixture = await recordFixture();
  try {
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": subject });
    // Have the first subscription request its normal rotation immediately.
    // The replacement runs the built Worker stream and its real source poll.
    let subscriptions = 0;
    page.on("request", (request) => {
      if (new URL(request.url()).pathname === "/api/snifferdog/stream")
        subscriptions++;
    });
    await page.route(
      "**/api/snifferdog/stream?*",
      (route) =>
        route.fulfill({
          status: 200,
          contentType: "text/event-stream",
          body: "event: renew\ndata: {}\n\n",
        }),
      { times: 1 },
    );
    await page.goto(fixture.url + "/sniffer-dog?mode=live");
    await page.getByRole("button", { name: "Follow archive updates" }).click();
    await expect(
      page.getByText("Following verified archive updates"),
    ).toBeVisible();
    await expect.poll(() => subscriptions).toBe(2);
    await expect(page.locator("tbody")).toContainText("Synthetic proof");
    fixture.online(false);
    await expect(
      page.getByRole("heading", { name: "Live telemetry unavailable" }),
    ).toBeVisible({ timeout: 12000 });
    await expect(page.getByText("Synthetic proof")).toHaveCount(0);
    await expect(page.locator(".mode-row .source-line")).toHaveCount(0);
    fixture.online(true);
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(page.locator("tbody")).toContainText("Synthetic proof");
    await expect(
      page.getByRole("button", { name: "Follow archive updates" }),
    ).toBeVisible();
  } finally {
    await page.goto("about:blank");
    await fixture.mf.dispose();
  }
});

test("policy links retain their search and changing simulation inputs clears old results", async ({
  page,
}) => {
  const instance = await testSite();
  try {
    await page.goto(instance.url + "/policies?q=Corporate");
    await expect(
      page.getByRole("textbox", { name: "Search policies" }),
    ).toHaveValue("Corporate");
    await page
      .getByRole("button", { name: /Corporate AI usage/ })
      .first()
      .click();
    const dialog = page.getByRole("dialog");
    await dialog
      .getByRole("button", { name: "Simulation", exact: true })
      .click();
    await dialog
      .getByLabel("Test condition")
      .selectOption("Unapproved application");
    await dialog.getByRole("button", { name: "Simulate", exact: true }).click();
    await expect(dialog.getByRole("status")).toContainText("Simulated");
    await dialog.getByLabel("Test group").selectOption("Finance");
    await expect(dialog.getByRole("status")).toHaveCount(0);
  } finally {
    await page.goto("about:blank");
    await instance.mf.dispose();
  }
});

test("filtered policy lists open the full registry for accurate neighbor moves", async ({
  page,
}) => {
  const instance = await testSite();
  try {
    await page.goto(
      instance.url + "/policies?q=Sensitive+data+egress&group=Finance",
    );
    await expect(page.locator(".policy-row")).toHaveCount(1);
    await expect(
      page.getByRole("button", { name: "Move Sensitive data egress up" }),
    ).toHaveCount(0);
    await page.getByRole("button", { name: "Open full policy order" }).click();
    await expect(page.locator(".policy-row")).toHaveCount(5);
    await expect(
      page.getByRole("textbox", { name: "Search policies" }),
    ).toHaveValue("");
    await page
      .getByRole("button", { name: "Move Sensitive data egress up" })
      .click();
    await expect(page.locator(".policy-row").first()).toContainText(
      "Sensitive data egress",
    );
    await page.reload();
    await expect(page.locator(".policy-row").first()).toContainText(
      "Sensitive data egress",
    );
  } finally {
    await page.goto("about:blank");
    await instance.mf.dispose();
  }
});

test("workspace search offers configured feature shortcuts for each environment", async ({
  page,
}) => {
  const fixture = await recordFixture();
  try {
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": subject });
    for (const mode of ["demo", "live"]) {
      await page.goto(fixture.url + "/alerts?mode=" + mode);
      await page
        .getByRole("button", { name: "Search workspace", exact: true })
        .first()
        .click();
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("textbox").fill("fixture");
      const shortcuts = dialog.getByRole("button", { name: /^Search .+ for/ });
      await expect(shortcuts).toHaveCount(mode === "live" ? 2 : 4);
      const alerts = dialog.getByRole("button", { name: /^Search Alerts for/ });
      await alerts.click();
      await expect(page).toHaveURL(new RegExp("/alerts\\?.*q=fixture"));
      expect(new URL(page.url()).searchParams.get("mode")).toBe(mode);
    }
  } finally {
    await page.goto("about:blank");
    await fixture.mf.dispose();
  }
});

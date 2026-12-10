import { expect, test } from "@playwright/test";
import { testSite } from "../support/site.mjs";

test("navigation links keep the live scope and previewing the tour preserves it", async ({
  page,
}) => {
  const site = await testSite();
  try {
    await page.goto(site.url + "/home?mode=live&group=Finance&days=14");
    await expect(
      page.getByRole("heading", { name: "Live telemetry unavailable" }),
    ).toBeVisible();
    const agents = page.getByRole("link", { name: "AI Agents", exact: true });
    const href = new URL((await agents.getAttribute("href"))!, site.url);
    expect(href.pathname).toBe("/ai-agents");
    expect(Object.fromEntries(href.searchParams)).toEqual({
      mode: "live",
      group: "Finance",
      days: "14",
    });
    await page.getByRole("button", { name: "Product tour" }).click();
    await page.getByRole("button", { name: "Skip tour" }).click();
    await expect(
      page.getByRole("button", { name: "Live environment" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Product tour" }).click();
    await page.getByRole("button", { name: "Start tour" }).click();
    await expect(page.getByRole("dialog")).toContainText("1 OF");
    await page.getByRole("button", { name: "Close tour" }).click();
    await expect(
      page.getByRole("button", { name: "Demo environment" }),
    ).toBeVisible();
    expect(new URL(page.url()).searchParams.get("mode")).toBe("demo");
  } finally {
    await site.mf.dispose();
  }
});

test("a failed live poll clears the source badge and open drawer until Retry reads fresh rows", async ({
  page,
}) => {
  let available = true;
  let name = "First synthetic event";
  const tenant = "shell-test-tenant",
    subject = "shell-test-operator";
  const site = await testSite({
    bindings: {
      VANIAN_API_ORIGIN: "https://reader.invalid",
      VANIAN_API_TOKEN: "synthetic-test-token",
      VANIAN_LIVE_MEMBERS: JSON.stringify({
        [subject]: { tenant, role: "Analyst" },
      }),
    },
    outboundService: async (req: Request) => {
      if (!available) return new Response(null, { status: 503 });
      const at = "2026-12-10T08:00:00Z";
      const row = {
        id: "synthetic-event",
        name,
        source: "Test reader",
        state: "Verified",
        at,
        group: "Finance",
        fields: {},
      };
      return Response.json(
        {
          rows: [row],
          total: 1,
          page: 1,
          pageSize: 20,
          groups: ["Finance"],
          ...(new URL(req.url).searchParams.has("id") ? { selected: row } : {}),
          meta: {
            mode: "live",
            asOf: at,
            processedAt: at,
            start: at,
            end: at,
            days: 7,
            role: "Analyst",
            status: "Verified",
            group: "Finance",
            source: row.source,
          },
        },
        { headers: { "X-Vanian-Tenant": tenant } },
      );
    },
  });
  try {
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": subject });
    await page.goto(site.url + "/runtime-activity?mode=live&group=Finance");
    await expect(page.locator(".source-line")).toContainText("Verified");
    await page.getByRole("button", { name: "Poll every 5 seconds" }).click();
    await page.getByText(name, { exact: true }).click();
    await expect(page.getByRole("dialog")).toContainText(name);
    available = false;
    await expect(
      page.getByRole("heading", { name: "Live telemetry unavailable" }),
    ).toBeVisible({ timeout: 12000 });
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page.locator(".source-line")).toHaveCount(0);
    await expect(page.getByText(name, { exact: true })).toHaveCount(0);
    await expect(
      page.getByLabel("Organization group", { exact: true }),
    ).toHaveValue("Finance");
    await page.getByRole("button", { name: "Data sources" }).click();
    await expect(page.getByRole("dialog")).toContainText("Disconnected");
    await page.getByRole("button", { name: "Close dialog" }).click();
    name = "Recovered synthetic event";
    available = true;
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(page.getByText(name, { exact: true })).toBeVisible();
    await expect(page.locator(".source-line")).toContainText("Verified");
  } finally {
    await site.mf.dispose();
  }
});

test("role and evaluation request forms recover after a failed submission", async ({
  page,
}) => {
  const site = await testSite();
  try {
    await page.goto(site.url);
    await expect(page.locator(".kpi").first()).toBeVisible();
    await page.getByRole("button", { name: "Workspace profile" }).click();
    await page.route(
      "**/api/session/role?*",
      (route) =>
        route.fulfill({
          status: 503,
          json: { error: { message: "Role update temporarily unavailable" } },
        }),
      { times: 1 },
    );
    await page.getByLabel("Demo role").selectOption("Analyst");
    await expect(page.getByRole("dialog").getByRole("alert")).toHaveText(
      "Role update temporarily unavailable",
    );
    await page.getByLabel("Demo role").selectOption("Analyst");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await page.getByRole("button", { name: "Product tour" }).click();
    await page.getByRole("button", { name: "Start tour" }).click();
    for (let step = 1; step < 9; step++)
      await page.getByRole("button", { name: "Next", exact: true }).click();
    await page.getByRole("button", { name: "Finish", exact: true }).click();
    await page.getByRole("button", { name: "Request a demo" }).click();
    await page.getByLabel("Work email").fill("synthetic@example.invalid");
    await page.getByLabel("Evaluation focus").fill("Synthetic workflow test");
    await page.route(
      "**/api/evaluation/request?*",
      (route) =>
        route.fulfill({
          status: 503,
          json: {
            error: { message: "Evaluation store temporarily unavailable" },
          },
        }),
      { times: 1 },
    );
    const submit = page.getByRole("button", { name: "Record demo request" });
    await submit.click();
    await expect(page.getByRole("dialog")).toContainText(
      "Evaluation store temporarily unavailable",
    );
    await expect(submit).toBeEnabled();
    await submit.click();
    await expect(page.getByRole("dialog")).toContainText(
      "Request recorded in this evaluation workspace",
    );
    await expect(submit).toBeDisabled();
  } finally {
    await site.mf.dispose();
  }
});

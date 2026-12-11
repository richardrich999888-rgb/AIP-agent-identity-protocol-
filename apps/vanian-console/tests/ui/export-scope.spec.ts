import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { testSite } from "../support/site.mjs";

const base = Date.parse("2026-12-09T12:00:00Z");
const iso = (time: number) => new Date(time).toISOString();
const tenant = "fixture-tenant";
const subject = "fixture-analyst";
const auditor = "fixture-auditor";

async function exportFixture() {
  let changes: Record<string, string | number> = {};
  let expireFirst = false;
  const pages: number[] = [];
  const site = await testSite({
    bindings: {
      VANIAN_GATEWAY_ORIGIN: "https://reader.invalid",
      VANIAN_GATEWAY_TOKEN: "fixture-token",
      VANIAN_LIVE_MEMBERS: JSON.stringify({
        [subject]: { tenant, role: "Analyst" },
        [auditor]: { tenant, role: "Auditor" },
      }),
    },
    outboundService: async (request: Request) => {
      const role = request.headers.get("x-vanian-role");
      const expectedSubject = role === "Analyst" ? subject : auditor;
      if (
        request.headers.get("x-vanian-subject") !== expectedSubject ||
        request.headers.get("x-vanian-tenant") !== tenant
      )
        return new Response(null, { status: 403 });
      const query = new URL(request.url).searchParams;
      const page = Number(query.get("page") ?? 1);
      const exporting = query.get("size") === "100";
      if (exporting) pages.push(page);
      const end = exporting ? base + page * 1000 : base;
      const start = end - 86400000;
      const source = "VANIAN Gateway";
      const meta = {
        mode: "live",
        source,
        asOf: iso(base),
        processedAt: iso(end),
        status: "Verified",
        role,
        group: "Operations",
        days: 1,
        start: iso(start),
        end: iso(end),
        ...(exporting && page === 2 ? changes : {}),
      };
      return Response.json(
        {
          meta,
          page,
          pageSize: 1,
          total: 2,
          rows: [
            {
              id: "record-" + page,
              name: (exporting ? "Fresh" : "Listed") + " " + role + " " + page,
              group: "Operations",
              source,
              state: "Verified",
              fields: {},
              at: iso(
                exporting && expireFirst && page === 1
                  ? start
                  : base - page * 1000,
              ),
            },
          ],
        },
        { headers: { "X-Vanian-Tenant": tenant } },
      );
    },
  });
  return {
    ...site,
    pages,
    changeOnSecondPage(value: typeof changes) {
      changes = value;
    },
    expireFirstRow(value: boolean) {
      expireFirst = value;
    },
  };
}

test("live CSV requires one source, snapshot, scope and complete rolling date window", async ({
  page,
}) => {
  const fixture = await exportFixture();
  try {
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": subject });
    await page.goto(fixture.url + "/evidence-audit?mode=live");
    await expect(page.locator("tbody")).toContainText("Listed Analyst 1");
    const action = page.getByRole("button", { name: "Export CSV" });
    const downloads: string[] = [];
    page.on("download", (file) => downloads.push(file.suggestedFilename()));
    const changes: Record<string, string | number>[] = [
      { asOf: iso(base + 1) },
      { group: "Finance" },
      { source: "Different archive" },
      { days: 7 },
      { start: iso(base - 4000) },
    ];
    for (const changed of changes) {
      fixture.changeOnSecondPage(changed);
      const previous = fixture.pages.length;
      await action.click();
      await expect.poll(() => fixture.pages.slice(previous)).toEqual([1, 2]);
      await expect(action).toBeEnabled();
      await expect(
        page.getByText(
          "The live source or selection changed. Refresh and export again.",
        ),
      ).toBeVisible();
    }
    fixture.changeOnSecondPage({});
    fixture.expireFirstRow(true);
    const previous = fixture.pages.length;
    await action.click();
    await expect.poll(() => fixture.pages.slice(previous)).toEqual([1, 2]);
    await expect(action).toBeEnabled();
    expect(downloads).toEqual([]);

    fixture.expireFirstRow(false);
    const downloaded = page.waitForEvent("download");
    await action.click();
    const file = await downloaded;
    const csv = await readFile((await file.path())!, "utf8");
    expect(csv).toContain("Fresh Analyst 1");
    expect(csv).toContain("Fresh Analyst 2");
    expect(csv).not.toContain("Listed");
    expect(csv).toContain(iso(base + 1000));
    expect(csv).toContain(iso(base + 2000));
    expect(downloads).toEqual(["vanian-live-evidence-audit.csv"]);
  } finally {
    await page.goto("about:blank");
    await fixture.mf.dispose();
  }
});

test("a role change on a mounted live table cancels its in-flight export", async ({
  page,
}) => {
  const fixture = await exportFixture();
  let release!: () => void;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  try {
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": subject });
    await page.goto(fixture.url + "/evidence-audit?mode=live");
    const table = page.locator(".table-shell");
    await expect(table).toContainText("Listed Analyst 1");
    await table.evaluate((el) => el.setAttribute("data-test-original", "yes"));
    await page.route("**/api/evidence?**", async (route) => {
      const query = new URL(route.request().url()).searchParams;
      if (
        query.get("size") !== "100" ||
        query.get("page") !== "1" ||
        route.request().headers()["oai-authenticated-user-id"] !== subject
      )
        return route.continue();
      const response = await route.fetch();
      await held;
      await route.fulfill({ response }).catch(() => {});
    });
    const downloads: string[] = [];
    page.on("download", (file) => downloads.push(file.suggestedFilename()));
    const action = table.getByRole("button", { name: "Export CSV" });
    const poll = page.getByRole("button", { name: "Poll every 5 seconds" });
    await poll.click();
    await action.click();
    await expect.poll(() => fixture.pages).toEqual([1]);
    await page.setExtraHTTPHeaders({ "oai-authenticated-user-id": auditor });
    await expect(table).toContainText("Listed Auditor 1", { timeout: 12000 });
    await expect(table).toHaveAttribute("data-test-original", "yes");
    await expect(action).toBeEnabled();
    release();

    const downloaded = page.waitForEvent("download");
    await action.click();
    const csv = await readFile((await (await downloaded).path())!, "utf8");
    expect(csv).toContain("Fresh Auditor 1");
    expect(csv).toContain("Fresh Auditor 2");
    expect(csv).not.toContain("Analyst");
    expect(fixture.pages).toEqual([1, 1, 2]);
    expect(downloads).toEqual(["vanian-live-evidence-audit.csv"]);
  } finally {
    release();
    await page.goto("about:blank");
    await fixture.mf.dispose();
  }
});

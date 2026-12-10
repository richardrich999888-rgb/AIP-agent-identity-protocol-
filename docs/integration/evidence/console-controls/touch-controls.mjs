import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
if (process.argv.length !== 4)
  throw new Error(
    "Usage: node touch-controls.mjs <built-console-directory> <report.json>",
  );
const [root, output] = process.argv.slice(2).map((p) => resolve(p));
process.chdir(root);
const require = createRequire(join(root, "package.json"));
const { chromium, expect } = require("@playwright/test");
const { testSite } = await import(
  pathToFileURL(join(root, "tests/support/site.mjs"))
);
const browser = await chromium.launch({
  executablePath: process.env.VANIAN_CHROMIUM,
  headless: true,
});
const site = await testSite();
const report = {
  engine: browser.browserType().name(),
  version: browser.version(),
  os: process.platform,
  workerIndexSha256: createHash("sha256")
    .update(await readFile("dist/server/index.js"))
    .digest("hex"),
  buildId: (await readFile("dist/server/BUILD_ID", "utf8")).trim(),
  environments: [],
  results: [],
};
try {
  for (const viewport of [
    { width: 360, height: 800 },
    { width: 393, height: 852 },
  ]) {
    const envName = viewport.width + "x" + viewport.height;
    const context = await browser.newContext({
      viewport,
      isMobile: true,
      hasTouch: true,
      deviceScaleFactor: 2,
    });
    const page = await context.newPage();
    const env = {
      viewport,
      isMobile: true,
      hasTouch: true,
      deviceScaleFactor: 2,
      observed: null,
    };
    report.environments.push(env);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    let current;
    const run = async (action, check) => {
      current = action;
      await check();
      report.results.push({ viewport: envName, action, result: "pass" });
    };
    try {
      await page.goto(site.url + "/home?mode=demo");
      await run("Load demo Home at touch width", async () => {
        await expect(page.locator(".kpi").first()).toBeVisible();
        env.observed = await page.evaluate(() => ({
          innerWidth,
          scrollWidth: document.documentElement.scrollWidth,
          maxTouchPoints: navigator.maxTouchPoints,
        }));
        assert.ok(env.observed.maxTouchPoints > 0);
        assert.ok(env.observed.scrollWidth <= env.observed.innerWidth);
      });
      const menu = page.getByRole("button", { name: "Open navigation" });
      await run("Tap navigation and open AI Agents", async () => {
        await menu.tap();
        await page.getByRole("link", { name: "AI Agents", exact: true }).tap();
        await expect(
          page.getByRole("heading", { name: "AI Agents", level: 1 }),
        ).toBeVisible();
        await expect(page.locator("tbody tr").first()).toBeVisible();
        await expect(page.locator(".mobile-shade")).toHaveCount(0);
      });
      await run(
        "Open a visible agent record, then close its drawer",
        async () => {
          const row = page.locator("tbody tr").first();
          const name = (await row.locator(".record-name b").innerText()).trim();
          await row.locator(".record-name b").tap();
          const dialog = page.getByRole("dialog");
          await expect(dialog).toContainText(name);
          await dialog.getByRole("button", { name: "Close dialog" }).tap();
          await expect(dialog).toHaveCount(0);
        },
      );
      await run("Search the navigation and open Policies", async () => {
        await menu.tap();
        await page.getByRole("button", { name: "Search navigation" }).tap();
        const dialog = page.getByRole("dialog", { name: "Search workspace" });
        await dialog.getByRole("textbox").fill("Policies");
        await dialog
          .locator(".search-results button")
          .filter({ hasText: /^Policies/ })
          .tap();
        await expect(
          page.getByRole("heading", { name: "Policies", level: 1 }),
        ).toBeVisible();
        await expect(page.locator(".policy-row").first()).toBeVisible();
        await expect(page.locator(".mobile-shade")).toHaveCount(0);
      });
      await run("Open the profile and change the demo role", async () => {
        await page.getByRole("button", { name: "Workspace profile" }).tap();
        await page.getByLabel("Demo role").selectOption("Auditor");
        await expect(page.getByRole("dialog")).toHaveCount(0);
        await page.getByRole("button", { name: "Workspace profile" }).tap();
        await expect(page.getByLabel("Demo role")).toHaveValue("Auditor");
      });
      await run(
        "Select Live and withhold demo rows on an unconfigured reader",
        async () => {
          await page
            .getByRole("dialog")
            .getByLabel("Data environment")
            .selectOption("live");
          await expect(
            page.getByRole("heading", { name: "Live telemetry unavailable" }),
          ).toBeVisible();
          await expect(page.locator(".policy-row,tbody tr")).toHaveCount(0);
        },
      );
      await run(
        "Tap Retry and observe the new live policies request",
        async () => {
          const fresh = page.waitForRequest(
            (r) =>
              new URL(r.url()).pathname === "/api/policies" &&
              new URL(r.url()).searchParams.get("mode") === "live",
          );
          await page.getByRole("button", { name: "Retry", exact: true }).tap();
          await fresh;
          await expect(
            page.getByRole("heading", { name: "Live telemetry unavailable" }),
          ).toBeVisible();
        },
      );
      await run(
        "Tap Open demo workspace to restore demo policy controls",
        async () => {
          await page.getByRole("button", { name: "Open demo workspace" }).tap();
          await expect(
            page.getByRole("button", { name: "Demo environment" }),
          ).toBeVisible();
          await expect(page.locator(".policy-row").first()).toBeVisible();
          assert.deepEqual(errors, []);
        },
      );
    } catch (e) {
      report.results.push({
        viewport: envName,
        action: current,
        result: "fail",
        message: String(e),
      });
      console.error(envName, current, String(e));
      process.exitCode = 1;
    } finally {
      await context.close();
    }
  }
} finally {
  await browser.close();
  await site.mf.dispose();
  await writeFile(output, JSON.stringify(report, null, 2) + "\n");
}
console.log(
  JSON.stringify({
    version: report.version,
    buildId: report.buildId,
    passed: report.results.filter((r) => r.result === "pass").length,
    failed: report.results.filter((r) => r.result === "fail").length,
  }),
);

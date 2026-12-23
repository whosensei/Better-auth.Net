import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";

test("report reads share a server-side pair across tabs and stop on logout", async ({ page, context }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByLabel("Full name").fill("Jordan");
  await page.getByLabel("Email address").fill(randomUUID() + "@example.test");
  await page.locator("#password").fill(randomUUID());
  await page.getByRole("button", { name: "Create account" }).click();
  const preview = (tab: typeof page) => tab.getByRole("button", { name: "Preview report" }).click();
  await preview(page);
  await expect(page.getByText("Project activity")).toBeVisible();
  const other = await context.newPage();
  await other.goto("/");
  const expiry = async () => (await context.cookies()).find(c => c.name.endsWith(".session_token"))!.expires;
  const initial = await expiry();
  if (process.env.SHORT_RENEWAL === "1") {
    // The short fixture uses an eight-second access token and a three-second slide interval.
    await page.waitForTimeout(8200);
  }
  const path = "/api/workspace/report-preview";
  const results = await Promise.all([page, other].map(tab => tab.evaluate(async url => {
    const response = await fetch(url);
    return [response.status, Object.keys(await response.json())];
  }, path)));
  expect(results).toEqual([[200, ["0"]], [200, ["0"]]]);
  if (process.env.SHORT_RENEWAL === "1") expect(await expiry()).toBeGreaterThan(initial);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByText("Welcome back")).toBeVisible();
  await preview(other);
  await expect(other.getByText("Sign in again to view reports.")).toBeVisible();
});

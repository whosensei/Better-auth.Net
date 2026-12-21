import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";

test("device management revokes sessions across independent cookie jars", async ({ browser, page }) => {
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  const other = await browser.newContext();
  try {
    const second = await other.newPage();
    await page.goto("/");
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByLabel("Full name").fill("Jordan");
    await page.getByLabel("Email address").fill(email);
    await page.locator("#password").fill(password);
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByText(email)).toBeVisible();

    async function signInElsewhere() {
      await second.goto(page.url());
      await second.getByLabel("Email address").fill(email);
      await second.locator("#password").fill(password);
      await second.getByRole("button", { name: "Sign in" }).click();
      await expect(second.getByText(email)).toBeVisible();
    }

    await signInElsewhere();
    await page.getByText("Manage devices").click();
    await expect(page.getByRole("listitem")).toHaveCount(2);
    await page.getByText("Refresh session").click();
    await expect(page.getByRole("status")).toHaveText("Session refreshed.");
    await page.getByText("Sign out device", { exact: true }).click();
    await expect(page.getByRole("listitem")).toHaveCount(1);
    await second.reload();
    await expect(second.getByText("Welcome back")).toBeVisible();

    await signInElsewhere();
    await page.getByRole("button", { name: "Account" }).click();
    await page.getByText("Manage devices").click();
    await page.getByText("Sign out other devices").click();
    await expect(page.getByRole("listitem")).toHaveCount(1);
    await second.reload();
    await expect(second.getByText("Welcome back")).toBeVisible();

    page.once("dialog", dialog => dialog.accept());
    await page.getByText("Sign out everywhere").click();
    await expect(page.getByText("Welcome back")).toBeVisible();
  } finally {
    await other.close();
  }
});

test("switch and remove accounts within one browser", async ({ page }) => {
  async function register(name: string) {
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByLabel("Full name").fill(name);
    await page.getByLabel("Email address").fill(randomUUID() + "@example.test");
    await page.locator("#password").fill(randomUUID());
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByText("Welcome, " + name)).toBeVisible();
  }
  await page.goto("/");
  await register("Rory");
  await page.getByText("Switch accounts").click();
  await page.getByText("Add account").click();
  await register("Casey");
  await page.getByText("Switch accounts").click();
  await page.getByText("Switch to account").click();
  await expect(page.getByText("Welcome, Rory")).toBeVisible();
  await page.getByText("Switch accounts").click();
  await page.getByRole("listitem").filter({ hasText: "Rory" }).getByText("Remove from browser").click();
  await expect(page.getByText("Welcome, Casey")).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByText("Welcome back")).toBeVisible();
  await page.getByText("Switch accounts").click();
  await expect(page.getByText("No saved accounts.")).toBeVisible();
});

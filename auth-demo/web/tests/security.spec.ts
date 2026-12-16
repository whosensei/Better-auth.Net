import { expect, test, type Page } from "@playwright/test";
import { randomUUID } from "node:crypto";

async function register(page: Page, checkWeak = false) {
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  const create = page.getByRole("button", { name: "Create account", exact: true });
  await page.goto("/");
  await create.click();
  await page.getByLabel("Full name").fill("Casey");
  await page.getByLabel("Email address").fill(email);
  if (checkWeak) {
    await page.locator("#password").fill("Password123!");
    await create.click();
    await expect(page.getByText(/Choose a different password/)).toBeVisible();
  }
  await page.locator("#password").fill(password);
  await create.click();
  await expect(page.getByRole("heading", { name: "Welcome, Casey" })).toBeVisible();
  return { email, password };
}

test("common passwords are rejected on registration and password change", async ({ page }) => {
  const { password } = await register(page, true);
  await page.getByRole("button", { name: "Change password" }).click();
  await page.getByLabel("Current password").fill(password);
  await page.getByLabel("New password").fill("Password123!");
  await page.getByRole("button", { name: "Save password" }).click();
  await expect(page.getByText(/Choose a different password/)).toBeVisible();
});

test("a locked user sees a retry time even with the right password", async ({ page }) => {
  const { email, password } = await register(page);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Email address").fill(email);
  const submit = page.getByRole("button", { name: "Sign in", exact: true });
  for (let i = 0; i <= 5; i++) {
    await page.locator("#password").fill(i === 5 ? password : "incorrect-password");
    const response = page.waitForResponse("**/api/auth/sign-in/email");
    await submit.click();
    const result = await response;
    expect(result.status()).toBe(i === 5 ? 429 : 401);
    if (i === 5) expect(Number(result.headers()["retry-after"])).toBeGreaterThan(0);
    await expect(submit).toBeEnabled();
  }
  await expect(page.getByText(/Too many requests. Try again in/)).toBeVisible();
  expect((await page.request.get("/api/workspace/reports")).status()).toBe(401);
});

test("reset delivery has a separate recipient budget", async ({ request }) => {
  const email = randomUUID() + "@example.test";
  for (let i = 0; i < 4; i++) {
    const result = await request.post("/api/auth/request-password-reset", {
      headers: { origin: "http://localhost:3210" }, data: { email }
    });
    expect(result.status()).toBe(i === 3 ? 429 : 200);
  }
});

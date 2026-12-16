import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readCode } from "./test-inbox";

test.skip(process.env.SOCIAL_TESTS !== "1", "Requires the isolated expiry tenant");
const origin = "http://expiry.localhost:3210";

test("expired password requires rotation and the tenant locks after two failures", async ({ page }) => {
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  const click = (name: string) => page.getByRole("button", { name, exact: true }).click();
  await page.goto(origin);
  await click("Create account");
  await page.getByLabel("Full name").fill("Casey");
  await page.getByLabel("Email address").fill(email);
  await page.locator("#password").fill(password);
  await click("Create account");
  await click("Sign out");
  await page.getByLabel("Email address").fill(email);
  await page.locator("#password").fill(password);
  // The isolated tenant uses a real two-second password lifetime.
  await page.waitForTimeout(2100);
  await click("Sign in");
  await expect(page.getByText(/Your password has expired/)).toBeVisible();
  expect((await page.request.get(origin + "/api/workspace/reports")).status()).toBe(401);
  await click("Forgot password?");
  await page.getByLabel("Email address").fill(email);
  await click("Send reset code");
  await expect(page.getByLabel("Email code")).toBeVisible();
  await page.getByLabel("Email code").fill(await readCode(email, "ResetPassword", "expiry"));
  await page.getByLabel("New password").fill(password);
  await click("Reset password");
  await expect(page.getByText(/different from your current password/)).toBeVisible();
  const next = randomUUID();
  await page.getByLabel("New password").fill(next);
  await click("Reset password");
  await expect(page.getByLabel("Email address")).toBeVisible();
  for (const expected of [401, 401, 429]) {
    const result = await page.request.post(origin + "/api/auth/sign-in/email", {
      headers: { origin }, data: { email, password: expected === 429 ? next : password }
    });
    expect(result.status()).toBe(expected);
  }
});

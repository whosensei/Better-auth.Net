import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readCode } from "./test-inbox";

test("confirm email, rotate credentials and recover access", async ({ page }) => {
  const original = randomUUID() + "@example.test";
  const updated = randomUUID() + "@example.test";
  const password = randomUUID();
  const changed = randomUUID();
  const recovered = randomUUID();
  const click = (name: string) => page.getByRole("button", { name, exact: true }).click();
  const heading = (title: string) => expect(page.getByRole("heading", { level: 1 })).toHaveText(title);
  async function signIn(email: string, secret: string) {
    await heading("Welcome back");
    await page.getByLabel("Email address").fill(email);
    await page.locator("#password").fill(secret);
    await click("Sign in");
    await heading("Welcome, Lee");
  }

  await page.goto("/");
  await click("Create account");
  await page.getByLabel("Full name").fill("Lee");
  await page.getByLabel("Email address").fill(original);
  await page.locator("#password").fill(password);
  await click("Create account");
  await click("Verify email");
  await click("Send verification code");
  await expect(page.getByLabel("Email code")).toBeVisible();
  await page.getByLabel("Email code").fill(await readCode(original, "VerifyEmail"));
  await click("Confirm email");
  await expect(page.getByText("Email verified")).toBeVisible();

  await click("Change password");
  await page.getByLabel("Current password").fill(password);
  await page.getByLabel("New password").fill(changed);
  await click("Save password");
  await signIn(original, changed);

  await click("Change email");
  await page.getByLabel("New email address").fill(updated);
  await page.getByLabel("Current password").fill(changed);
  await click("Send confirmation code");
  await heading("Confirm new email");
  await page.getByLabel("Email code").fill(await readCode(updated, "ChangeEmail"));
  await click("Confirm new email");
  await signIn(updated, changed);
  await expect(page.getByText(updated)).toBeVisible();

  await click("Sign out");
  await click("Forgot password?");
  await page.getByLabel("Email address").fill(updated);
  await click("Send reset code");
  await heading("Reset password");
  await page.getByLabel("Email code").fill(await readCode(updated, "ResetPassword"));
  await page.getByLabel("New password").fill(recovered);
  await click("Reset password");
  await signIn(updated, recovered);
  await click("Sign out");
  await heading("Welcome back");
});

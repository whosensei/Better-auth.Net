import { expect, test, type Page } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readCode } from "./test-inbox";

import { authenticatorCode } from "./authenticator";

async function register(page: Page) {
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  const click = (name: string) => page.getByRole("button", { name, exact: true }).click();
  async function submit(action: string) {
    await page.getByLabel("Email address").fill(email);
    await page.locator("#password").fill(password);
    await click(action);
  }
  await page.goto("/");
  await click("Create account");
  await page.getByLabel("Full name").fill("Lee");
  await submit("Create account");
  return { email, password, click, async login() {
    await click("Sign out");
    await submit("Sign in");
  }};
}

async function verifyEmail(page: Page, email: string, click: (name: string) => Promise<void>) {
  await click("Verify email");
  await click("Send verification code");
  await expect(page.getByRole("textbox", { name: "Email code", exact: true })).toBeVisible();
  await page.getByRole("textbox", { name: "Email code", exact: true }).fill(await readCode(email, "VerifyEmail"));
  await click("Confirm email");
  await expect(page.getByText("Email verified")).toBeVisible();
}

test("authenticator, device trust, recovery and removal", async ({ page }) => {
  const { password, click, login } = await register(page);
  const settings = "Two-step verification";
  async function recover(code: string) {
    await click("Use a recovery code");
    await page.getByLabel("Recovery code").fill(code);
    await click("Verify code");
  }
  await click(settings);
  await page.getByLabel("Current password").fill(password);
  await click("Continue");
  const image = page.getByAltText("Authenticator setup QR code");
  await expect.poll(() => image.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBeGreaterThan(0);
  await page.getByText("Enter a setup key instead").click();
  const secret = await page.locator("details code").innerText();
  await page.getByLabel("Authenticator code").fill(authenticatorCode(secret));
  await click("Verify code");
  const list = page.locator("li code");
  await expect(list).toHaveCount(8);
  const codes = await list.allTextContents();
  await click("I saved my codes");

  await login();
  await page.getByLabel("Trust this device").check();
  expect((await page.request.get("/api/workspace/reports")).status()).toBe(401);
  await page.getByLabel("Authenticator code").fill(authenticatorCode(secret, 1));
  await click("Verify code");
  await login();
  await click(settings);
  await click("Forget trusted devices");
  await expect(page.getByText("Trusted devices cleared.")).toBeVisible();
  await click("Cancel");
  await login();
  await recover(codes[0]);
  await click(settings);
  await page.getByLabel("Current password").fill(password);
  await click("Turn off verification");
  await recover(codes[1]);
  await login();
  await expect(page.getByRole("heading", { name: "Welcome, Lee" })).toBeVisible();
});

test("email enrollment requires a verified mailbox", async ({ page }) => {
  const { email, password, click } = await register(page);
  await click("Two-step verification");
  await expect(page.locator('option[value="email"]')).toHaveCount(0);
  await click("Cancel");
  await verifyEmail(page, email, click);
  await click("Two-step verification");
  await page.getByLabel("Verification method").selectOption("email");
  await page.getByLabel("Current password").fill(password);
  await click("Continue");
  await expect(page.getByRole("textbox", { name: "Email code", exact: true })).toBeVisible();
  await page.getByRole("textbox", { name: "Email code", exact: true }).fill(await readCode(email, "TwoFactor"));
  await click("Verify code");
  await expect(page.locator("li code")).toHaveCount(8);
});

test("choose email or authenticator on the same verified account", async ({ page }) => {
  const { email, password, click, login } = await register(page);
  await verifyEmail(page, email, click);
  await click("Two-step verification");
  await page.getByLabel("Current password").fill(password);
  await click("Continue");
  await page.getByText("Enter a setup key instead").click();
  const secret = await page.locator("details code").innerText();
  await page.getByLabel("Authenticator code").fill(authenticatorCode(secret));
  await click("Verify code");
  await click("I saved my codes");

  await login();
  await expect(page.getByLabel("Authenticator code")).toBeVisible();
  await click("Send a code to my email");
  const field = page.getByRole("textbox", { name: "Email code", exact: true });
  await expect(field).toBeVisible();
  expect((await page.request.get("/api/workspace/reports")).status()).toBe(401);
  const code = await readCode(email, "TwoFactor");
  await click("Use authenticator app");
  await expect(page.getByLabel("Authenticator code")).toHaveValue("");
  await click("Use email code");
  await field.fill(code);
  await click("Verify code");
  await expect(page.getByText(email)).toBeVisible();

  await login();
  await expect(page.getByRole("button", { name: "Send a code to my email" })).toBeVisible();
  await page.getByLabel("Authenticator code").fill(authenticatorCode(secret, 1));
  await click("Verify code");
  await expect(page.getByText(email)).toBeVisible();
});

test("reopen authenticator setup and replace recovery codes", async ({ page }) => {
  const { password, click } = await register(page);
  await click("Two-step verification");
  await page.getByLabel("Current password").fill(password);
  await click("Continue");
  await page.getByText("Enter a setup key instead").click();
  const secret = await page.locator("details code").innerText();
  await page.getByLabel("Authenticator code").fill(authenticatorCode(secret));
  await click("Verify code");
  const previous = await page.locator("li code").first().innerText();
  await click("I saved my codes");
  await click("Two-step verification");
  await page.getByLabel("Current password").fill(password);
  await click("Show authenticator QR code");
  await page.getByText("Enter a setup key instead").click();
  await expect(page.locator("details code")).toHaveText(secret);
  await click("Done");
  await page.getByLabel("Current password").fill(password);
  page.once("dialog", dialog => dialog.accept());
  await click("Regenerate recovery codes");
  await expect(page.locator("li code")).toHaveCount(8);
  const replacement = await page.locator("li code").first().innerText();
  expect(replacement).not.toBe(previous);
  await click("I saved my codes");
  await click("Two-step verification");
  await click("Test verification");
  await click("Use a recovery code");
  await page.getByLabel("Recovery code").fill(previous);
  await click("Verify code");
  await expect(page.getByRole("status")).toContainText("Check the code");
  await page.getByLabel("Recovery code").fill(replacement);
  await click("Verify code");
  await expect(page.getByText("Verification successful.")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

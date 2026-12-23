import { expect, test, type Page } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { readCode } from "./test-inbox";

test.skip(process.env.SOCIAL_TESTS !== "1", "Requires the isolated administration fixture");

const click = (page: Page, name: string) => page.getByRole("button", { name, exact: true }).click();

async function createWorkspace(page: Page) {
  const admin = JSON.parse(await readFile("../api/.test-inbox/platform-test.json", "utf8"));
  const slug = "lab-" + randomUUID().slice(0, 10);
  await page.goto("http://admin.localhost:3210/");
  await page.getByLabel("Administrator email").fill(admin.email);
  await page.getByLabel("Password").fill(admin.password);
  await click(page, "Sign in");
  await page.getByLabel("Workspace slug").fill(slug);
  await click(page, "Create workspace");
  await expect(page.getByRole("heading", { name: slug })).toBeVisible();
  return slug;
}

test("invite a supplier, revoke access and suspend a workspace", async ({ page, context }) => {
  const slug = await createWorkspace(page);
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  await click(page, "Invitations");
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("User category").selectOption("supplier");
  await click(page, "Send invitation");
  await expect(page.getByText("Invitation sent.")).toBeVisible();
  const first = await readCode(email, "Invitation", slug);
  await click(page, "Resend");
  await expect(page.getByText("Invitation sent again.")).toBeVisible();
  const token = await readCode(email, "Invitation", slug);
  expect(token).not.toBe(first);

  const tenant = await context.newPage();
  await tenant.goto("http://" + slug + ".localhost:3210/");
  await expect(tenant.getByRole("button", { name: "Create account" })).toHaveCount(0);
  await click(tenant, "Accept invitation");
  await tenant.getByLabel("Invitation code").fill(token);
  await tenant.getByLabel("Full name").fill("Uma");
  await tenant.getByLabel("New password").fill(password);
  await click(tenant, "Accept invitation");
  await expect(tenant.getByText("External user · supplier")).toBeVisible();
  await click(page, "Users");
  await expect(page.getByText(email)).toBeVisible();
  await click(page, "Revoke sessions");
  await expect(page.getByText("Sessions revoked.")).toBeVisible();
  await tenant.reload();
  await expect(tenant.getByRole("heading", { name: "Welcome back" })).toBeVisible();
  await click(page, "Suspend user");
  await expect(page.getByText("supplier · Suspended", { exact: false })).toBeVisible();
  await tenant.getByLabel("Email address").fill(email);
  await tenant.locator("#password").fill(password);
  await click(tenant, "Sign in");
  await expect(tenant.getByText("Check your email and password.")).toBeVisible();
  await click(page, "Reactivate user");
  await expect(page.getByText("User reactivated.")).toBeVisible();
  await click(tenant, "Sign in");
  await expect(tenant.getByText(email)).toBeVisible();

  await click(page, "Settings");
  await click(page, "Suspend workspace");
  await click(page, "Confirm suspension");
  await expect(page.getByText("Workspace suspended.")).toBeVisible();
  await tenant.reload();
  await expect(tenant.getByText("Workspace unavailable")).toBeVisible();
  await click(page, "Reactivate workspace");
  await expect(page.getByText("Workspace reactivated.")).toBeVisible();
  await tenant.reload();
  await expect(tenant.getByText("Welcome back")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("administrator provisions an org account with mandatory MFA", async ({ page, context }) => {
  const slug = await createWorkspace(page);
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  await click(page, "Settings");
  await page.getByLabel("Registration").selectOption("admin-only");
  await page.getByLabel("Require MFA").selectOption("true");
  await click(page, "Save settings");
  await expect(page.getByText("Settings saved.")).toBeVisible();
  await click(page, "Users");
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Full name").fill("Mira");
  await page.getByLabel("Initial password").fill(password);
  await click(page, "Create user");
  await expect(page.getByText("User created.")).toBeVisible();
  const tenant = await context.newPage();
  await tenant.goto("http://" + slug + ".localhost:3210/");
  await expect(tenant.getByRole("button", { name: "Accept invitation" })).toHaveCount(0);
  await tenant.getByLabel("Email address").fill(email);
  await tenant.locator("#password").fill(password);
  await click(tenant, "Sign in");
  await expect(tenant.getByLabel("Authenticator code")).toBeVisible();
});

test("superadmin saves a workspace password policy and reopens it by slug", async ({ page }) => {
  const slug = await createWorkspace(page);
  await click(page, "Settings");
  await page.getByLabel("Password expiry (days)").fill("90");
  await page.getByLabel("Failed attempts before lockout").fill("2");
  await page.getByLabel("Count failures over (minutes)").fill("8");
  await page.getByLabel("Lock duration (minutes)").fill("12");
  await click(page, "Save settings");
  await expect(page.getByText("Settings saved.")).toBeVisible();
  await page.reload();
  await page.getByLabel("Find by exact slug").fill(slug);
  await click(page, "Open settings");
  await expect(page.getByLabel("Password expiry (days)")).toHaveValue("90");
  await expect(page.getByLabel("Failed attempts before lockout")).toHaveValue("2");
  await expect(page.getByLabel("Count failures over (minutes)")).toHaveValue("8");
  await expect(page.getByLabel("Lock duration (minutes)")).toHaveValue("12");
  await page.getByLabel("Password expiry (days)").fill("");
  await click(page, "Save settings");
  await expect(page.getByText("Settings saved.")).toBeVisible();
  const result = await page.request.get("http://admin.localhost:3210/api/platform/tenants/" + slug);
  expect((await result.json()).passwordPolicy.passwordLifetimeSeconds).toBeNull();
});

test("workspace security overrides persist and a policy-only change preserves sign-in settings", async ({ page }) => {
  const slug = await createWorkspace(page);
  await click(page, "Settings");
  await page.getByLabel("Window (seconds)").fill("120");
  await page.getByLabel("Requests per address", { exact: true }).fill("75");
  await page.getByLabel("POST requests per route and address").fill("6");
  await page.getByLabel("Emails per recipient and route").fill("2");
  await page.getByLabel("Pwned Passwords lookup").selectOption("true");
  await page.getByLabel("Set session lifetimes").check();
  await page.getByLabel("Sliding expiration").selectOption("true");
  await page.getByLabel("Automatic renewal interval (minutes)").fill("15");
  await page.getByLabel("Session lifetime (minutes)", { exact: true }).fill("60");
  await page.getByLabel("Maximum lifetime including renewals (minutes)").fill("180");
  await page.getByLabel("JWT access token lifetime (minutes)").fill("10");
  await page.getByLabel("Trusted device lifetime (minutes)").fill("0");
  await page.getByLabel("MFA recovery codes").selectOption("false");
  await click(page, "Save settings");
  await expect(page.getByText("Settings saved.")).toBeVisible();

  await page.reload();
  await page.getByLabel("Find by exact slug").fill(slug);
  await click(page, "Open settings");
  await expect(page.getByLabel("Window (seconds)")).toHaveValue("120");
  await expect(page.getByLabel("Pwned Passwords lookup")).toHaveValue("true");
  await expect(page.getByLabel("Sliding expiration")).toHaveValue("true");
  await expect(page.getByLabel("Automatic renewal interval (minutes)")).toHaveValue("15");
  await expect(page.getByLabel("JWT access token lifetime (minutes)")).toHaveValue("10");
  await expect(page.getByLabel("MFA recovery codes")).toHaveValue("false");
  const origin = "http://admin.localhost:3210";
  const result = await page.request.post(origin + "/api/platform/tenants/" + slug + "/policies", {
    headers: { origin }, data: { screening: {}, sessions: {} }
  });
  expect(result.status()).toBe(200);
  expect(await result.json()).toMatchObject({
    registrationMode: "invitation-only", allowPassword: true,
    screening: { checkPwnedPasswords: null }, sessions: { lifetimeMinutes: null, slidingExpiration: null, renewalIntervalMinutes: null },
    factors: { trustedDeviceMinutes: 0, allowRecoveryCodes: false },
    rateLimits: { requestLimit: 75, sensitiveRequestLimit: 6, deliveryLimit: 2, requestWindowSeconds: 120 }
  });
});

test("audit dashboard filters workspace events and displays attribution", async ({ page }) => {
  const slug = await createWorkspace(page);
  await click(page, "Audit history");
  await page.getByPlaceholder("Action, workspace, IP or ID").fill("tenant.create");
  await click(page, "Apply");
  const row = page.locator(".history summary").filter({ hasText: slug }).first();
  await expect(row).toContainText("Success");
  await row.click();
  await expect(page.getByText("Administrator", { exact: true })).toBeVisible();
  await expect(page.getByText("Trace ID", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await click(page, "Back to management");
  await expect(page.getByRole("heading", { name: slug })).toBeVisible();
});

test("administrator reviews a user's logins and revokes their session", async ({ page, context }) => {
  const slug = await createWorkspace(page);
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Full name").fill("Mira");
  await page.getByLabel("Initial password").fill(password);
  await click(page, "Create user");
  await expect(page.getByText("User created.")).toBeVisible();
  const tenant = await context.newPage();
  await tenant.goto("http://" + slug + ".localhost:3210/");
  await tenant.getByLabel("Email address").fill(email);
  await tenant.locator("#password").fill(password);
  await click(tenant, "Sign in");
  await expect(tenant.getByText(email)).toBeVisible();
  await click(page, "View history");
  await click(page, "Login history");
  const login = page.locator(".history summary").filter({ hasText: "sign-in.email" });
  await expect(login).toContainText("Success");
  await login.click();
  page.once("dialog", dialog => dialog.accept());
  await click(page, "Revoke all sessions");
  await expect(page.getByText(/Sessions revoked for/)).toBeVisible();
  await tenant.reload();
  await expect(tenant.getByRole("heading", { name: "Welcome back" })).toBeVisible();
  await click(page, "All events");
  await expect(page.locator(".history summary").first()).toContainText("user.revoke-sessions");
});

test("manage a user, inspect delegated permissions and remove access", async ({ page, context }) => {
  const slug = await createWorkspace(page);
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Full name").fill("Mira");
  await page.getByLabel("Initial password").fill(password);
  await click(page, "Create user");
  await expect(page.getByText("User created.")).toBeVisible();
  await page.getByLabel("Search users").fill("Nobody");
  await click(page, "Apply filters");
  await expect(page.getByText("0 matching users")).toBeVisible();
  await click(page, "Reset filters");
  await click(page, "Manage user");
  await page.getByLabel("Full name").fill("Sam");
  await page.getByLabel("Username", { exact: true }).fill("Sam.Studio");
  await click(page, "Save user");
  await expect(page.getByText(/Sam · Org user/)).toBeVisible();
  await click(page, "Manage user");
  const replacement = randomUUID();
  await page.getByLabel("New password").fill(replacement);
  await click(page, "Set password");
  await expect(page.getByText("Password set. All sessions revoked.")).toBeVisible();
  const tenant = await context.newPage();
  await tenant.goto("http://" + slug + ".localhost:3210/");
  await tenant.getByLabel("Email address or username").fill("SAM.STUDIO");
  await tenant.locator("#password").fill(replacement);
  await click(tenant, "Sign in");
  await expect(tenant.getByText(email)).toBeVisible();
  await click(page, "Manage user");
  await click(page, "Revoke session");
  await expect(page.getByText("No active sessions.")).toBeVisible();
  await tenant.reload();
  await expect(tenant.getByText("Welcome back")).toBeVisible();
  page.once("dialog", dialog => dialog.accept());
  await click(page, "Impersonate user");
  await expect(page.getByText("Impersonating " + email)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Workspace access" })).toBeVisible();
  await click(page, "Open reports");
  await expect(page.getByText("Project activity")).toBeVisible();
  await click(page, "Open billing");
  await expect(page.getByText("Access denied for this user.")).toBeVisible();
  await click(page, "Stop impersonation");
  await expect(page.getByText("Impersonation stopped.")).toBeVisible();
  await click(page, "Manage user");
  await page.getByLabel("Reason").fill("Access review");
  await click(page, "Apply suspension");
  await expect(page.getByText(/Access review · Until/)).toBeVisible();
  await click(page, "Reactivate user");
  await expect(page.getByText("User reactivated.")).toBeVisible();
  await click(page, "Manage user");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  page.once("dialog", dialog => dialog.accept());
  await click(page, "Delete user");
  await expect(page.getByText("User deleted.")).toBeVisible();
  await expect(page.getByText("0 matching users")).toBeVisible();
});

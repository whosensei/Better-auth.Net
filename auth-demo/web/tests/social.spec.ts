import { expect, test, type Page } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readCode } from "./test-inbox";
import { authenticatorCode } from "./authenticator";

test.skip(process.env.SOCIAL_TESTS !== "1", "Requires the isolated social-tests.sh host");

async function simulateProvider(page: Page, provider: string, email: string) {
  const endpoint = provider === "Google" ? "https://accounts.google.com/**" : "https://login.microsoftonline.com/**";
  await page.route(endpoint, async route => {
    const query = new URL(route.request().url()).searchParams;
    expect(query.get("code_challenge_method")).toBe("S256");
    expect(query.has("client_secret")).toBe(false);
    if (provider === "Google") expect(query.get("access_type")).toBe("offline");
    else expect(query.get("scope")?.split(" ")).toContain("offline_access");
    const callback = new URL(query.get("redirect_uri")!);
    callback.searchParams.set("state", query.get("state")!);
    callback.searchParams.set("code", [query.get("nonce"), query.get("code_challenge"), email, "profile"].join("|"));
    await route.fulfill({ status: 302, headers: { location: callback.href } });
  });
}

for (const provider of ["Google", "Microsoft"]) {
  test(provider + " sign-in requires local MFA on enrollment and return", async ({ page }) => {
    const email = randomUUID() + "@example.test";
    const button = (name: string) => page.getByRole("button", { name, exact: true });
    await simulateProvider(page, provider, email);
    await page.goto("/");
    await button("Continue with " + provider).click();
    if (provider === "Microsoft") {
      await expect(page.getByLabel("Email code")).toBeVisible();
      await page.getByLabel("Email code").fill(await readCode(email, "SocialRegistration"));
      await button("Confirm email").click();
    }
    await page.getByText("Enter a setup key instead").click();
    expect((await page.request.get("/api/workspace/reports")).status()).toBe(401);
    const secret = await page.locator("details code").innerText();
    await page.getByLabel("Authenticator code").fill(authenticatorCode(secret));
    await button("Verify code").click();
    await expect(page.locator("li code")).toHaveCount(8);
    await button("I saved my codes").click();
    await expect(page.getByText(email)).toBeVisible();
    await button("Sign out").click();
    await button("Continue with " + provider).click();
    await expect(page.getByLabel("Authenticator code")).toBeVisible();
    expect((await page.request.get("/api/workspace/reports")).status()).toBe(401);
    if (provider === "Microsoft") {
      await button("Send a code to my email").click();
      const field = page.getByRole("textbox", { name: "Email code", exact: true });
      await expect(field).toBeVisible();
      await field.fill(await readCode(email, "TwoFactor"));
    } else {
      await page.getByLabel("Authenticator code").fill(authenticatorCode(secret, 1));
    }
    await button("Verify code").click();
    await expect(page.getByText(email)).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  });
}


test("a verified account can link Google and use it to sign in", async ({ page }) => {
  const email = randomUUID() + "@example.test";
  const password = randomUUID();
  const click = (name: string) => page.getByRole("button", { name, exact: true }).click();
  await simulateProvider(page, "Google", email);
  await page.goto("/");
  await click("Create account");
  await page.getByLabel("Full name").fill("Lee");
  await page.getByLabel("Email address").fill(email);
  await page.locator("#password").fill(password);
  await click("Create account");
  await click("Verify email");
  await click("Send verification code");
  await expect(page.getByLabel("Email code")).toBeVisible();
  await page.getByLabel("Email code").fill(await readCode(email, "VerifyEmail"));
  await click("Confirm email");
  await click("Link a sign-in provider");
  await page.getByLabel("Current password").fill(password);
  await click("Link Google");
  await click("Sign out");
  await click("Continue with Google");
  await page.getByText("Enter a setup key instead").click();
  const secret = await page.locator("details code").innerText();
  await page.getByLabel("Authenticator code").fill(authenticatorCode(secret));
  await click("Verify code");
  await click("I saved my codes");
  await expect(page.getByRole("heading", { name: "Welcome, Lee" })).toBeVisible();
  await click("Link a sign-in provider");
  await page.getByLabel("Current password").fill(password);
  await click("View Google profile");
  await expect(page.getByRole("status")).toContainText(email);
  page.once("dialog", dialog => dialog.accept());
  await click("Unlink Google");
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
});

test("Generic OAuth form post adds an MFA-protected second account", async ({ page }) => {
  const email = randomUUID() + "@example.test";
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  await page.route("https://id.test/login**", async route => {
    const query = new URL(route.request().url()).searchParams;
    expect(query.get("response_mode")).toBe("form_post");
    expect(query.get("prompt")).toBe("select_account");
    expect(query.get("redirect_uri")).toBe("http://localhost:3210/auth/form-post");
    const code = [query.get("nonce"), query.get("code_challenge"), email, "profile"].join("|");
    await route.fulfill({ contentType: "text/html", body: `<form method="post" action="http://localhost:3210/auth/form-post">
      <input name="state" value="${query.get("state")}"><input name="code" value="${code}">
      </form><script>document.forms[0].submit()</script>` });
  });
  await page.goto("/");
  await button("Create account").click();
  await page.getByLabel("Full name").fill("Morgan");
  await page.getByLabel("Email address").fill(randomUUID() + "@example.test");
  await page.locator("#password").fill(randomUUID());
  await button("Create account").click();
  await expect(page.getByText("Welcome, Morgan")).toBeVisible();
  await button("Switch accounts").click();
  await button("Add account").click();
  await button("Continue with Workspace Identity").click();
  await page.getByText("Enter a setup key instead").click();
  const secret = await page.locator("details code").innerText();
  await page.getByLabel("Authenticator code").fill(authenticatorCode(secret));
  await button("Verify code").click();
  await button("I saved my codes").click();
  await expect(page.getByText(email)).toBeVisible();
  await button("Switch accounts").click();
  await button("Switch to account").click();
  await expect(page.getByText("Welcome, Morgan")).toBeVisible();
  await button("Sign out").click();
  await expect(page.getByText("Welcome back")).toBeVisible();
});

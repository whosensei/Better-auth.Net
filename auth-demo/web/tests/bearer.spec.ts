import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { request } from "node:https";

test.skip(process.env.BEARER_TESTS !== "1", "Requires the API with Bearer__SigningKey set");

function api(path: string, token?: string, body?: object) {
  return new Promise<{ status?: number; issued?: string }>((resolve, reject) => {
    const req = request({
      hostname: "127.0.0.1", port: 7249, servername: "studio.example.test",
      ca: readFileSync("../demo.crt"), path, method: body ? "POST" : "GET",
      headers: { host: "studio.example.test", "content-type": "application/json",
        ...(token ? { authorization: "Bearer " + token } : {}) },
    }, res => {
      const issued = res.headers["set-auth-token"];
      res.resume();
      res.on("end", () => resolve({ status: res.statusCode, issued: typeof issued === "string" ? issued : undefined }));
    });
    req.on("error", reject);
    req.end(body ? JSON.stringify(body) : undefined);
  });
}

test("direct session bearer works without cookies and stays out of browser responses", async ({ page }) => {
  const account = { name: "Lee", email: randomUUID() + "@example.test", password: randomUUID() };
  const login = await api("/api/auth/sign-up/email", undefined, account);
  expect(login.status).toBe(200);
  expect(Boolean(login.issued)).toBe(true);
  expect((await api("/api/me", login.issued)).status).toBe(200);
  if (process.env.SHORT_RENEWAL === "1") {
    await page.waitForTimeout(3200);
    const renewed = await api("/api/me", login.issued);
    expect(renewed.status).toBe(200);
    expect(Boolean(renewed.issued)).toBe(true);
    login.issued = renewed.issued;
  }
  expect((await api("/api/auth/sign-out", login.issued, {})).status).toBe(200);
  expect((await api("/api/me", login.issued)).status).toBe(401);

  await page.goto("/");
  await page.getByLabel("Email address").fill(account.email);
  await page.locator("#password").fill(account.password);
  const response = page.waitForResponse(r => r.url().endsWith("/api/auth/sign-in/email"));
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  expect(Boolean((await response).headers()["set-auth-token"])).toBe(false);
  await expect(page.getByText(account.email)).toBeVisible();
});

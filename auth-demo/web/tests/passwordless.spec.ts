import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readCode } from "./test-inbox";

test("email sign-in, key issuance, redaction and revocation", async ({ page }) => {
  const email = randomUUID() + "@example.test";
  await page.goto("/");
  const post = (path: string, data: object) => page.evaluate(async ({ path, data }) => {
    const response = await fetch("/api/auth/" + path, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data),
    });
    return { status: response.status, text: await response.text() };
  }, { path, data });
  expect((await post("email-otp/send-verification-otp", { email })).status).toBe(200);
  const code = await readCode(email, "SignInOtp");
  expect((await post("sign-in/email-otp", { email, code })).status).toBe(200);
  expect((await post("sign-in/email-otp", { email, code })).status).toBe(401);
  const issue = await post("api-key/create", { name: "Report" });
  expect(issue.status).toBe(201);
  const { key, info } = JSON.parse(issue.text);
  const list = () => page.evaluate(async () => (await fetch("/api/auth/api-key/list")).text());
  expect(await list()).toContain(info.id);
  expect(await list()).not.toContain(key);
  expect((await post("api-key/delete", { id: info.id })).status).toBe(200);
  expect(JSON.parse(await list())).toEqual([]);
});

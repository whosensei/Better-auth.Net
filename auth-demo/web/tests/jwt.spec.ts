import { expect, test } from "@playwright/test";
import { createPublicKey, randomUUID, verify } from "node:crypto";

test("Studio signs a session assertion verifiable with its public JWKS", async ({ page }) => {
  await page.goto("/");
  const status = () => page.evaluate(async () => (await fetch("/api/auth/token")).status);
  expect(await status()).toBe(401);
  const { keys } = await page.evaluate(async () => (await fetch("/api/auth/jwks")).json());
  expect(keys).toHaveLength(1);
  expect(Object.keys(keys[0]).sort()).toEqual(["alg", "crv", "kid", "kty", "use", "x", "y"]);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByLabel("Full name").fill("Jordan");
  await page.getByLabel("Email address").fill(randomUUID() + "@example.test");
  await page.locator("#password").fill(randomUUID());
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByText("Welcome, Jordan")).toBeVisible();
  const { token } = await page.evaluate(async () => (await fetch("/api/auth/token")).json());
  const [header, payload, signature] = token.split(".");
  const metadata = JSON.parse(Buffer.from(header, "base64url").toString());
  expect(metadata.alg).toBe("ES256");
  expect(metadata.kid).toBe(keys[0].kid);
  const key = createPublicKey({ key: keys[0], format: "jwk" });
  expect(verify("sha256", Buffer.from(header + "." + payload), { key, dsaEncoding: "ieee-p1363" },
    Buffer.from(signature, "base64url"))).toBe(true);
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
  expect(claims.iss).toBe("https://studio.example.test");
  expect(claims.aud).toBe("studio-api");
  expect(claims.exp).toBeGreaterThan(Date.now() / 1000);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByText("Welcome back")).toBeVisible();
  expect(await status()).toBe(401);
});

import { createHash } from "node:crypto";
import { expect } from "@playwright/test";
import { readFile, unlink } from "node:fs/promises";
import { join } from "node:path";

export async function readCode(email: string, purpose: "PhoneOtp" | "PhoneReset" | "SignInOtp" | "DeleteAccount" | "VerifyEmail" | "ChangeEmail" | "ResetPassword" | "TwoFactor" | "SocialRegistration" | "Invitation", tenant = "studio") {
  const key = createHash("sha256").update(email).digest("hex").toUpperCase();
  const file = join(process.cwd(), "../api/.test-inbox", tenant + "-" + purpose + "-" + key + ".json");
  const message = JSON.parse(await readFile(file, "utf8"));
  await unlink(file);
  expect(message.Recipient).toBe(email);
  expect(message.TenantSlug).toBe(tenant);
  return message.Token as string;
}

import { securityMessage } from "../../lib/security-message";
export type Tenant = { id: string; slug: string; active: boolean };
import type { SecurityPolicies } from "./security-policies";
export type Settings = Tenant & SecurityPolicies & {
  passwordPolicy: {
    passwordLifetimeSeconds: number | null;
    failureLimit: number;
    failureWindowMinutes: number;
    lockDurationMinutes: number;
  };
  registrationMode: string;
  allowPassword: boolean;
  firstLoginSsoDomains?: string[];
  genericOAuthEnabled: boolean | null;
  googleEnabled: boolean | null;
  microsoftEnabled: boolean | null;
  requireMfa: boolean | null;
  allowTotp: boolean | null;
  allowEmailOtp: boolean | null;
};
export type Person = {
  id: string; email: string; name?: string; suspended?: boolean; externalType?: string;
  username?: string; displayUsername?: string; image?: string; emailVerified?: boolean; twoFactorEnabled?: boolean; suspensionReason?: string; suspendedUntil?: string;
  status?: string; expiresAt?: string;
};

export async function platform<T>(path: string, data?: object): Promise<T> {
  const response = await fetch("/api/platform/" + path, {
    method: data ? "POST" : "GET", cache: "no-store",
    headers: { "Content-Type": "application/json" }, body: data ? JSON.stringify(data) : undefined
  });
  if (!response.ok) {
    if (response.status === 401 && path !== "sign-in/email") location.reload();
    throw new Error(await securityMessage(response, true) ?? (response.status === 401 ? "Check your administrator credentials."
      : response.status === 404 ? "Workspace or record not found."
      : response.status === 409 ? "This record already exists or has changed. Refresh and try again."
      : response.status === 503 ? "Invitation delivery failed. Try again."
      : response.status === 403 ? "This action is disabled by the workspace policy."
      : "Check your entries and confirm that the selected sign-in methods are configured."));
  }
  return response.json();
}

export type Run = (work: () => Promise<void>, message?: string) => void;

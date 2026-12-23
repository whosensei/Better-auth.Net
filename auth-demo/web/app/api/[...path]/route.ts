import { backend, localTenant } from "../../../lib/backend";

const routes = new Set([
  "guest/start", "guest/end",
  "update-user", "delete-user", "delete-user/confirm", "social/account-info",
  "invitations/accept", "social/start", "social/logout-url", "social/unlink", "social/complete", "social/confirm-email",
  "two-factor/challenge", "two-factor/get-totp-uri", "two-factor/generate-backup-codes",
  "two-factor/verify-totp", "two-factor/verify-otp", "two-factor/verify-backup-code",
  "two-factor/send-otp", "two-factor/enable", "two-factor/disable", "two-factor/forget-devices",
  "multi-session/set-active", "multi-session/revoke", "refresh-session", "revoke-session", "revoke-other-sessions", "revoke-sessions",
  "phone-number/send-otp", "phone-number/verify", "sign-in/phone-number", "phone-number/remove",
  "phone-number/request-password-reset", "phone-number/reset-password",
  "sign-in/email-otp", "email-otp/send-verification-otp", "api-key/create", "api-key/update", "api-key/delete",
  "sign-up/email", "sign-in/email", "sign-in/username", "is-username-available", "sign-out",
  "request-password-reset", "reset-password", "change-password",
  "send-verification-email", "verify-email", "change-email", "confirm-email-change",
].map(route => "/api/auth/" + route));

const platformWrite = /^\/api\/platform\/(?:audit\/search|sign-in\/(email|username)|sign-out|tenants(?:\/[a-z0-9-]+\/(?:settings|policies|suspend|reactivate|users|invitations|users\/[a-f0-9-]+\/(?:suspend|reactivate|revoke-sessions|update|delete|impersonate|set-password|sessions\/[a-f0-9-]+\/revoke)|users\/impersonation\/stop|invitations\/[a-f0-9-]+\/(?:resend|revoke)))?)$/;
const platformRead = /^\/api\/platform\/tenants(?:\/[a-z0-9-]+(?:\/(?:users(?:\/(?:impersonation|[a-f0-9-]+(?:\/sessions)?))?|workspace\/(?:access|reports|billing)|invitations))?)?$/;

export async function POST(request: Request) {
  const path = new URL(request.url).pathname;
  if (path !== "/api/feedback" && !routes.has(path) && !platformWrite.test(path)) return new Response(null, { status: 404 });
  const host = request.headers.get("host");
  if (!localTenant(host) ||
      request.headers.get("origin") !== "http://" + host) {
    return new Response(null, { status: 403 });
  }
  return backend(path, request.headers.get("cookie") ?? "", await request.text(), request.headers.get("user-agent") ?? "",
    /^\/api\/auth\/(sign-in\/email|sign-up\/email|request-password-reset)$/.test(path)
      ? request.headers.get("x-captcha-response") : null);
}

export async function GET(request: Request) {
  const path = new URL(request.url).pathname;
  if (!platformRead.test(path) && !["/api/auth/get-session", "/api/workspace/report-preview", "/api/feedback/ratings", "/api/auth/api-key/list", "/api/auth/options", "/api/auth/two-factor/methods", "/api/auth/social/providers", "/api/auth/social/accounts", "/api/auth/token", "/api/auth/jwks", "/api/auth/list-sessions", "/api/auth/multi-session/list-device-sessions", "/api/workspace/reports", "/api/workspace/billing"].includes(path))
    return new Response(null, { status: 404 });
  const query = new URL(request.url).searchParams;
  if (platformRead.test(path) && path.endsWith("/users")) {
    const filters = new URLSearchParams();
    for (const key of ["search", "email", "sort", "descending", "limit", "offset", "suspended", "external", "verified", "twoFactor"])
      if (query.has(key)) filters.set(key, query.get(key)!);
    return backend(path + (filters.size ? "?" + filters : ""), request.headers.get("cookie") ?? "");
  }
  const offset = Number(query.get("offset"));
  const suffix = platformRead.test(path) && Number.isSafeInteger(offset) && offset > 0 ? "?offset=" + offset : "";
  return backend(path + suffix, request.headers.get("cookie") ?? "");
}

# Tenants and users

The reusable code lives in Auth.AspNetCore/Platform (`../src/Auth.AspNetCore/Platform`) and Auth.AspNetCore/Invitations (`../src/Auth.AspNetCore/Invitations`). A host chooses whether to expose the platform API. Apply all migrations through `ManagedScimConnections`. See [in-process services and policy updates](services.md).

## Host setup

```csharp
builder.Services.AddAuth(connectionString, "example.test");
builder.Services.AddAuthSecurity();
builder.Services.AddCredentialEmails<ApplicationEmailSender>();
builder.Services.AddTwoFactor();
builder.Services.AddAuthentication("Auth").AddAuthSession();
builder.Services.AddAuthorization();

// Register AddSocialLogin here if the host supplies provider credentials.
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapAuth();
app.MapAuthPlatform();
```

ApplicationEmailSender implements ICredentialEmailSender from Auth.Core.Credentials. Handle CredentialPurpose.Invitation by delivering the supplied token, expiration and the tenant login address to the supplied recipient. Construct the address using the trusted parent domain and message.TenantSlug. Keep tokens out of application logs and query strings. The existing [offline platform bootstrap](setup.md) creates the first platform administrator. No tenant role or external subtype grants platform access.

## Platform API

Use the reserved HTTPS admin host and platform session cookie. The following paths are relative to /api/platform. List routes return at most 100 records. Pass an integer offset to page through them. Only the platform directory spans tenants. Each management request selects one tenant by slug. A suspended workspace permits reading its settings and reactivation.

| Method and path | Purpose |
| --- | --- |
| POST /sign-in/email and /sign-out | Open or close the separate platform session |
| GET /tenants | List workspace IDs, slugs and activation state |
| POST /tenants | Create with slug and optional registrationMode. Default is admin-only |
| GET /tenants/&#123;slug&#125; | Read the stored policy overrides |
| POST /tenants/&#123;slug&#125;/settings | Replace the policy overrides using the complete settings payload below |
| POST /tenants/&#123;slug&#125;/suspend or /reactivate | Disable or restore tenant access. Suspension clears tenant sessions, pending social requests and device trust |
| GET /tenants/&#123;slug&#125;/users | Search user summaries and return users, total, limit and offset |
| POST /tenants/&#123;slug&#125;/users | Provide name, email and optional classification. A password is required unless the domain supports first-login SSO. |
| POST /tenants/&#123;slug&#125;/users/&#123;userId&#125;/suspend or /reactivate | Block or restore a user. Reactivation requires fresh sign-in |
| POST /tenants/&#123;slug&#125;/users/&#123;userId&#125;/revoke-sessions | Invalidate all sessions, device trust, pending MFA and credential links for this identity |
| GET /tenants/&#123;slug&#125;/invitations | List pending, accepted, revoked and expired invitations without token material |
| POST /tenants/&#123;slug&#125;/invitations | Send an invitation for an email and optional classification |
| POST /tenants/&#123;slug&#125;/invitations/&#123;id&#125;/resend or /revoke | Replace the token and deadline or permanently close the invitation |

### Example settings

```json
{
  "registrationMode": "invitation-only",
  "allowPassword": true,
  "googleEnabled": null,
  "genericOAuthEnabled": null,
  "microsoftEnabled": null,
  "requireMfa": true,
  "allowTotp": true,
  "allowEmailOtp": false
}
```

Send registrationMode and allowPassword on every settings update. For the other fields, null or omission inherits the host configuration. A provider needs host-supplied credentials for this tenant before it can be enabled. Secrets stay in the host. The API rejects disabling every available primary sign-in method. SocialPolicy.RequireMfa and previously enrolled factors still apply. Review existing enrollments before restricting MFA options.

| Mode | Public sign-up | Invite | Direct provisioning |
| --- | --- | --- | --- |
| public | Yes | Yes | Yes |
| invitation-only | No | Yes | Yes |
| admin-only | No | No | Yes |

Tenant settings return firstLoginSsoDomains. For those domains, omit the password to provision a user for enterprise SSO. For social-only onboarding use invitations and configure the provider callback for that tenant. Switching to admin-only revokes outstanding invitations. Disabling a sign-in method blocks sessions authenticated through that method while it remains disabled. Use explicit revocation for permanent invalidation.

## Tenant onboarding

An org user needs only an email in the invitation request. For a supplier use `{"email":"buyer@example.test","isExternal":true,"externalType":"supplier"}`. Use externalType `invited` for an invited participant. Hosts can register additional types in ExternalUserOptions. Business roles, groups, supplier membership and resource access remain application-owned.

Invitations expire after 48 hours. Only a token hash is stored in the auth database. One pending invitation per tenant and address is allowed. Resend an expired invitation or revoke it before issuing another. A pending invitation reserves its email against ordinary public sign-up. A delivery failure closes that token. SQL row versions prevent concurrent acceptance, resend or revocation from consuming the same invitation twice.

Use the tenant host for these routes under /api/auth.

1. GET /options to read the slug and public registration, password and invitation flags.
2. For a password, POST `token`, `name` and `password` to /invitations/accept. The stored invitation supplies the address and user category. Possession of the emailed code verifies the address.
3. For Google or Microsoft, POST `provider` and `invitationToken` to /social/start. Complete the normal provider callback. The provider email must match the invitation. The callback rechecks expiry, revocation and tenant policy.
4. Complete any returned MFA enrollment or challenge. The account and invitation acceptance are saved together when the session or MFA challenge is saved. If MFA enrollment is interrupted, sign in again with the new credentials.

The local demo uses an isolated test inbox. Before production use a protected delivery transport, HTTPS on separate hosts, protected Data Protection keys and host-level request limits. Deleting a tenant remains outside the user administration API.

## User administration

Apply `20261213130000_UserAdministration` before starting preview 8. Existing suspended users remain suspended indefinitely. The directory returns a page object and the native API takes a `UserQuery`. Suspension uses a `SuspensionRequest`. The demo and sample use the new contracts directly.

Use the scoped `IUserService` after authenticating with `IPlatformAuthService`. The HTTP base path is `/api/platform/tenants/{slug}/users` on the admin host. Tenant cookies and application JWTs confer no platform authority.

| Method | Relative request | Behaviour |
|---|---|---|
| ListUsersAsync | GET collection | Search and page summaries |
| CreateUserAsync | POST collection | Provision with classification and an optional password for SSO domains |
| GetUserAsync | GET /&#123;id&#125; | Profile, verification, MFA status and active suspension |
| UpdateUserAsync | POST /&#123;id&#125;/update | Partial name, email, emailVerified, image or removeImage |
| SuspendUserAsync | POST /&#123;id&#125;/suspend | `{"reason":"Access review","durationSeconds":3600}` or `{}` for indefinite suspension |
| ReactivateUserAsync | POST /&#123;id&#125;/reactivate | Release the block |
| SetPasswordAsync | POST /&#123;id&#125;/set-password | Supply password. Tenant password policy applies |
| ListSessionsAsync | GET /&#123;id&#125;/sessions | Active sessions, including delegated sessions, without tokens |
| RevokeSessionAsync | POST /&#123;id&#125;/sessions/&#123;sessionId&#125;/revoke | Revoke only that session |
| RevokeSessionsAsync | POST /&#123;id&#125;/revoke-sessions | Revoke all sessions and device trust |
| DeleteUserAsync | POST /&#123;id&#125;/delete | Permanently delete this identity and dependent authentication rows |
| ImpersonateAsync | POST /&#123;id&#125;/impersonate | Start delegated access |
| GetImpersonationAsync | GET /impersonation | Resolve the current delegated session |
| StopImpersonationAsync | POST /impersonation/stop | Remove the current delegation |

The directory accepts `search` for name or email, exact `email`, boolean `suspended`, `verified`, `external` and `twoFactor`, `sort` (email, name or id), `descending`, `offset` and `limit` (1–100). A stable ID tie-breaker keeps pages ordered. Field names are allowlisted to avoid exposing authentication columns.

Changing an email clears verification unless explicitly attested by an administrator. Email or verification changes and password replacement invalidate existing sessions. Suspensions invalidate credentials and sessions immediately. Expiry permits a fresh sign-in. It never revives an old session. The directory displays the reason while suspended. Audit records include the duration or deadline and revocation count without copying free-text reasons or secrets. Deletion preserves audit history and leaves host-owned business data to the application.

### Impersonation integration

The platform and tenant have separate host-only cookies. The port keeps the administrator signed in and binds one delegation per workspace to that exact platform login. It expires after 15 minutes or at platform session expiry, whichever comes first. Stop, targeted session revocation, platform sign-out and user suspension end delegated access. A new administrator login cannot resume it.

For an application endpoint, opt into impersonation on the platform host with a `slug` route parameter. Require the same application permissions used by the ordinary tenant route.

```csharp
app.MapGet("/api/platform/tenants/{slug}/workspace/reports", ReadReports)
    .WithMetadata(new AllowImpersonation())
    .RequirePermission("Reports", PermissionAction.View);
```

The principal represents the target user. The `impersonated_by` claim identifies the administrator and `amr` is `impersonation`. There is no tenant password or MFA assertion. Host code must enforce its resource permissions and log application actions. Auth records start, resolution and stop with both IDs. Ordinary tenant authentication, credential operations and delegated OAuth token endpoints do not accept this session. The demo opts in its workspace access, reports and billing reads. Administrative actions continue under the platform identity.

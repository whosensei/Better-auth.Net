# Preview 13 module guide

The four optional packages depend on Auth.Core and Auth.Abstractions. The application selects packages and supplies policy. Auth.AspNetCore maps only registered services under /api/auth. Auth.SqlServer owns locking, keys, foreign keys and row versions. Apply AuthenticationModules, KeyRefill and EnterpriseLifecycle in order. Before downgrade, resolve organization-owned keys explicitly because the earlier schema requires a user owner. Test the upgrade on a copy before deployment.

| Table | Scope and invariants |
|---|---|
| EmailProofs | One protected proof per tenant, address and purpose. A SQL update lock serializes replacement, attempt accounting and consumption |
| ApiKeys | One digest per tenant and key. A check constraint requires one owner, either a local user or an organization ID from the application. Quota, refill and rate checks share one transaction |
| SsoProviders | Tenant and provider ID, protected client configuration, DNS challenge, deadline and activation state |
| SamlReplays | Unique tenant and issuer-bound message digest with an expiration index |
| FederationRequests | Tenant, browser-bound state hash, provider fingerprint, nonce and five-minute expiry. Conditional deletion elects one callback |
| FederationIdentities | Tenant, provider authority and hashed subject. A second unique index prevents duplicate identities per local user and authority |
| ScimUsers | One directory per tenant user. External IDs are unique within a directory. Active state is independent of administrative suspension |
| ScimGroups | Directory-local names and external IDs, protected by row versions |
| ScimMembers | Composite group and user foreign keys enforce the same tenant and directory |

Register the modules after AddAuth. Register AddAuthSecurity for request and delivery limits. Supply AddCredentialEmails with a real transport. Keep the data protection key ring persistent, protected and shared across instances. The snippets assume host-owned policy functions and a secret store. [The SQL fixture](../tests/Auth.IntegrationTests/AuthFixture.cs) gives a working registration using test credentials.

```csharp
using Auth.ApiKeys;
using Auth.Enterprise;
using Auth.Passwordless;
using Auth.Scim;

services.AddPasswordless(o =>
{
    o.ForTenant = passwordlessPolicy;
    o.LinkPage = confirmationPage;
});
services.AddApiKeys(o =>
{
    o.ForTenant = keyPolicy;
    o.Authorize = canGrantPermissions;
});
services.AddEnterprise(o => o.ForTenant = trustedProviders);
services.AddScim(o => o.ForTenant = trustedDirectories);
services.AddAuthentication("Auth").AddAuthSession().AddAuthApiKey();
```

Use scoped IPasswordlessService, IApiKeyService, IEnterpriseService and IScimService directly. Follow [client binding](using-services.md) for non-HTTP callers. Never share one client scope between users. The existing operation runner binds the tenant, enforces origin and request limits, invokes scoped IPluginGuard implementations in registration order and audits the result. Guards receive tenant ID, operation path and cancellation. A false result vetoes the operation with 403. Guards run before plugin-specific identity checks. Use the permission callback to authorize actual key grants. No general event bus or delivery queue is installed.

## Phone authentication

Apply `VerifiedPhoneNumbers` before starting the host. It adds a nullable `auth.Users.PhoneNumber` and a unique filtered index per tenant. Existing accounts have no phone login. Only verified numbers are stored, so clearing a number also clears `PhoneNumberVerified`. SCIM contact numbers and identity provider claims do not grant phone access.

Reference Auth.Passwordless and register phone support independently of AddPasswordless. Supply your own SMS transport. The following example assumes an application service named `sms` that accepts a PhoneMessage and a cancellation token.

```csharp
using Auth.Passwordless;

services.AddPhoneNumber(options =>
{
    options.ForTenant = (_, slug) => slug == "studio"
        ? new PhoneNumberPolicy(SignUpOnVerification: true)
        : null;
    options.SendOtp = (message, ct) => sms.SendAsync(message, ct);
});
```

Await delivery or durable queue acceptance. Never log the message or return codes to the browser. The default generates six digits with a five-minute lifetime, three attempts and a 30-second resend interval. Configure Auth.Security for client and destination limits. Codes use Data Protection and the tenant's SQL proof store. A resend after cooldown replaces the previous code. Verification and password recovery use separate purposes. Successful consumption commits before account writes. Request a fresh code if a later operation fails.

Resolve `IPhoneNumberService` from a tenant-bound scope or use these JSON POST paths under `/api/auth`. Use an international number with a leading plus and ASCII digits. Preserve leading zeros in codes.

| Path | Body and result |
|---|---|
| `/phone-number/send-otp` | `phoneNumber` requests verification |
| `/phone-number/verify` | `phoneNumber`, `code`, optional `name` for registration. Check `twoFactorRequired` before assuming sign-in completed. Set `disableSession` to verify without signing in |
| `/sign-in/phone-number` | `phoneNumber`, `password` use the local password policy |
| `/phone-number/request-password-reset` | `phoneNumber` returns the same acknowledgment for unknown numbers |
| `/phone-number/reset-password` | `phoneNumber`, `otp`, `newPassword` set or replace a password and revoke sessions |
| `/phone-number/remove` | Send `currentPassword` when applicable. A verified email is required to release the number |

The session principal reports `amr` as `sms` for a phone code and `pwd` for a phone password. Completed multi-factor sign-in reports `mfa`.

To link or replace a number, send a code to the new number and verify with `updatePhoneNumber: true` in the owner's cookie session. Supply `currentPassword` for local password accounts. Otherwise use a primary provider session less than ten minutes old. Linking and removal revoke the account's sessions. A number belonging to another user cannot be transferred. The server-only `ConsumeOtpAsync` spends a verification code without creating a user or session.

Registration defaults to off. Enabling it still respects tenant registration, invitation, email verification, MFA and provisioning policy. The default temporary mailbox is a random address under phone.invalid and remains unverified. To add a mailbox, set a password using phone recovery, sign in and complete the normal change-email flow. A deployment requiring verified email should link numbers from eligible existing accounts.

For additional registration fields, set `RegistrationFields = ["lastName"]` on the tenant's phone policy. Send `additionalFields` as a JSON object of strings on verification. The service rejects unknown field names, more than 32 entries, keys over 256 characters and values over 1,024 characters. On creation, the provisioning hook receives the fields in `ProvisioningRequest.Attributes`. Treat all values as untrusted profile data. Validate required fields in `BeforeCreateAsync` and save approved values in host tables in `BeforeCommitAsync`. Existing users' profiles are unchanged.

Use `Validate` to narrow accepted numbers. With `VerifyOtp` configured, `SendOtp` receives a random challenge reference in `Code`. Bind it to the provider's verification transaction, tenant, destination and purpose. The provider sends its own numeric code. Verify the submitted code against that transaction. The local attempt limit and single-use check still apply. `OnVerified` and `OnPasswordReset` are best-effort notifications. Use provisioning hooks for transactional registration decisions.

## Email

SendAsync accepts sign-in, magic-link, email-verification, forget-password or change-email. The sender receives CredentialEmail with purpose, recipient, expiry, token and an HTTPS Link for magic links. Set LinkPage to a trusted tenant-specific HTTPS application page. Disable MagicLinks for hosts without that page. Read email and code from the URL fragment, remove it from history, show the destination account, then submit only on confirmation. Avoid third-party scripts on that page. The local HTTP demo enables email OTP and keys and uses its local test inbox.

| POST | Body |
|---|---|
| /sign-in/magic-link | email |
| /magic-link/verify or /sign-in/email-otp | email, code, optional name for registration |
| /email-otp/send-verification-otp | email, type, currentPassword when required |
| /email-otp/request-password-reset | email |
| /email-otp/request-email-change | new address as email, currentPassword when required |
| /email-otp/verify-email or /email-otp/change-email | email, code |
| /email-otp/reset-password | email, code, newPassword |

Numeric defaults are six digits, five minutes, three attempts and a 30-second resend interval. Resend after cooldown replaces the prior code. Proof consumption commits before the account operation so a later failure requires a fresh proof. Registration checks tenant policy and pending invitations. Existing unverified password accounts must verify before passwordless sign-in. Inspect SignInOutcome.TwoFactorRequired before assuming a session exists.

## API keys

Use a verified interactive session for owner operations. POST /api-key/create accepts name, permissions, expiresIn seconds, quota and optional metadata text. Only the create response includes the secret. GET /api-key/list and /api-key/get?id=… return metadata. POST /api-key/update accepts id and changed fields. POST /api-key/delete takes id. POST /api-key/delete-all-expired-api-keys cleans the current caller's expired keys.

For named policies supply ApiKeyOptions.Configurations. The default policy comes from ForTenant. Send configId when creating a key. A policy with OrganizationOwned enabled also requires organizationId. ManagedOrganizations receives tenant ID, actor ID and operation (create, get, list, update or delete). It returns the organization IDs that actor can administer. OrganizationGrant receives tenant ID, organization ID, configuration ID and permissions. Check that the organization is active in this tenant and authorizes those grants. Both hooks deny by default. Back them with the application's current organization directory. Keep organization IDs stable and revoke keys before removing an organization.

GET /api-key/list defaults to personal keys. Pass organizationId to select an authorized organization and configId to narrow either list. The verification principal carries ConfigId and exactly one of UserId and OrganizationId. Policies must distinguish the two. The ApiKey scheme emits config_id plus either a name identifier or organization_id. Removing the manager does not revoke an organization's keys.

Set Authorize to check the entire grant against current permissions at creation, permission changes and verification. By default only empty grants are permitted. MaxQuota caps the initial budget. Configure both RefillSeconds and RefillAmount to reset finite budgets on the next eligible use. Permissions are exact, case-sensitive strings. Never put secrets in names or metadata.

```csharp
var result = await keys.VerifyAsync(rawKey, ["reports.read"], cancellation);
if (result.Value is not { } principal) return Results.StatusCode(result.StatusCode);
return await reports.ReadAsync(principal.TenantId, principal.UserId, principal.OrganizationId, cancellation);
```

Alternatively select the ApiKey scheme explicitly on the endpoint and require the scope claim in an authorization policy. The scheme reads X-Api-Key and charges a valid key before ASP.NET policy evaluation. Use one verification path per request. A key does not grant access to user session management.

## Enterprise sign-in

See [host provisioning hooks](provisioning.md) for identity resolution, validation and transactional application writes in SSO and SCIM.

Static EnterpriseProvider entries are trusted host configuration. For dynamic providers use IProviderManagement with a verified interactive session. CanManage checks tenant and actor. Approve must validate the entire registration against an independent allowlist including issuer, exact HTTPS destinations, callback, tenant domain, directory and intended grant policy. It runs again on each provider load. Never accept arbitrary registration URLs. DNS ownership alone cannot authorize internal network requests.

POST /sso/register issues a 24-hour challenge. Publish Value as TXT at Host, then POST /sso/verify-domain/{id}. Re-registering replaces the configuration, invalidates its previous challenge and disables sign-in until verified again. POST /sso/delete-provider/{id} removes trust. Dynamic and static provider IDs must be distinct. The resolver uses system DNS by default. ResolveTxt permits an application-owned resolver. Static providers still require independent domain verification.

For both modes, configure EnterpriseProvider per tenant. Pin login and callback URLs, issuer, audience, email domain and either OidcEndpoints or SigningCertificatePem. Each provider needs a unique ID. Keep confidential client secrets in a vault. Use a stable, distinct issuer and audience per trust boundary. Directory binds the provider to SCIM. Directory providers always require an active SCIM assignment.

### Sign in with an admin-created account

Set `registrationMode` to `admin-only`. Configure the tenant's trusted provider through `EnterpriseOptions.ForTenant` or an approved `ProviderRegistration`. For example, adapt an existing trusted configuration inside the tenant callback.

```csharp
var provider = trustedProvider with
{
    Directory = null,
    AllowRegistration = false,
    AllowFirstLoginBinding = true
};
```

Both switches default to false. First-login binding applies tenant-wide for this provider. Only enable it for a provider authoritative for the domain, with a directory-controlled email claim. Review the flag in the host approval callback for managed providers. OIDC requires verified email. SAML requires a signed email attribute and a persistent NameID format.

Create the account through the platform users endpoint with its name and email. The password is optional for matching domains. The first successful SSO exchange verifies the address and binds the subject to the existing account. Accounts created by accepting an admin invitation also carry admin provenance. An outstanding invitation alone cannot sign in. Revoke stale accounts before mailbox reassignment.

Subsequent logins use the same tenant, provider and subject. A changed address in the trusted domain can sign in if it belongs to no other account. The local email stays unchanged, so update it separately before reassigning the mailbox. Conflicting subjects and suspended accounts are rejected. No session bypasses the tenant MFA policy.

Creating an unknown user during SSO requires both `AllowRegistration = true` and public tenant registration. Social OAuth linking remains separate.

GET /sso/providers supports a domain query. POST /sign-in/sso with providerId returns a URL to navigate to in the initiating browser. Starting another exchange replaces its correlation cookie. The callback returns the ordinary sign-in outcome. Exclude identity callbacks and their bodies, queries, cookies and authorization headers from request logs.

- OIDC uses code flow with PKCE S256, client secret POST, pinned JWKS and RS256. Register /sso/callback/{providerId} for GET. Require a verified email, stable subject and matching nonce.
- SAML uses HTTP Redirect for AuthnRequest and HTTP POST for /sso/saml2/sp/acs/{providerId}. Import /sso/saml2/sp/metadata/{providerId}. Configure signed assertions with RSA-SHA256, SHA-256 digest, persistent NameID, email and optional displayName attributes. The ACS shows a same-origin confirmation form. Its POST to /sso/saml2/verify/{providerId} validates the assertion and browser binding. The initial cross-site POST issues no session.

### SAML options

Supply EnterpriseOptions.Certificate from the host key store. The certificate must include an RSA private key for logout and decryption. The library publishes only the public certificate in metadata. Encrypted assertions use AES-256-GCM with RSA-OAEP SHA-256 and MGF1-SHA256. The decrypted assertion must still carry a valid signature. Enable AllowIdpInitiated explicitly for unsolicited POSTs with empty RelayState and no InResponseTo. This flow lacks SP browser correlation. Require deliberate user confirmation and limit it to trusted IdPs. Assertion IDs are consumed once across instances.

Set Logout to the IdP HTTP POST logout endpoint. POST /sso/saml2/logout/{providerId} starts sign-out from the original browser. Configure /sso/saml2/slo/{providerId} as the service provider POST callback. Both directions use signed messages, an explicit browser form and a five-minute response window. Logout revokes all local sessions and pending challenges for that subject and provider. It does not target individual SessionIndex values. The signing profile uses RSA-SHA256, SHA-256 digest, exclusive canonicalization and an enveloped signature.

## SCIM

Use /scim/v2 with an Authorization bearer token generated by OpaqueToken.Generate(). Store only OpaqueToken.Hash(token) in ScimDirectory.TokenHash. Assign a distinct token per directory and tenant. Rotate by replacing trusted configuration. Discovery includes ServiceProviderConfig, Schemas and ResourceTypes. Users and Groups support GET collection and item, collection POST and item PUT, PATCH and DELETE. Use application/scim+json, a known content length up to 1 MiB and If-Match for conditional writes. Lists use startIndex and count, capped at 100 rows. Equality filters support id, externalId and displayName plus userName, emails.value and active on Users.

Schemas and ResourceTypes advertise urn:ietf:params:scim:schemas:extension:enterprise:2.0:User. The extension accepts employeeNumber, costCenter, organization, division, department and manager.value. Manager IDs must resolve inside the same directory. The core profile supports name.givenName, name.familyName, title, userType, locale, preferredLanguage and timezone. Use the extension URN as the JSON object key or prefix of a PATCH path.

Filters accept up to ten equality terms joined by and within 4,096 characters. Example `active eq true and department eq "Platform"`. Use attributes or excludedAttributes for field selection. The filter scope follows the local Better Auth collection parser. Arbitrary boolean expressions and substring operators are unsupported.

Set userName to the canonical mailbox and externalId to the exact IdP subject. Directory-managed users are ordinary organization users. The directory is authoritative for their assigned sign-in flow. Membership changes accept local user IDs, up to 1,000 per group. PATCH accepts up to 100 operations. Group membership does not grant application permissions automatically. Deactivation revokes sessions, device trust and personal keys. Reactivation preserves any separate administrator suspension. DELETE permanently removes the provisioned user and dependent records. Use active=false for reversible suspension.

See the [parity tracker](../../docs/operation-parity.md#preview-13-modules) before deployment. Run `sh tests/keycloak.sh` for live OIDC and SAML sign-in against a disposable Keycloak realm, or `sh tests/keycloak.sh --release` for the complete release suite with that realm. Run from better-auth-dotnet with Docker, OpenSSL, Python 3, curl and a restored solution. The script creates temporary credentials, pins a localhost TLS certificate inside the test client, binds only to loopback and stops the container on exit. The provider fixture enables signed assertions and authentication statements. The test submits Keycloak login forms and checks the application HTTP callbacks, session cookies and replay rejection. It covers public JIT and a separate admin-only tenant with JIT, password login and SCIM assignment disabled. For each protocol it checks denial before provisioning, admin creation without a password, initial binding and repeat sign-in to the same account. Direct dotnet test runs skip this fixture unless AUTH_TEST_ISSUER is set by the script. Logout, encryption, unsolicited login, TXT verification and SCIM use controlled test fixtures. Validate each production provider and run an independent security review before deployment.

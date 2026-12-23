# Preview 13 module guide

The portable modules depend on Auth.Core and Auth.Abstractions. The application selects packages and supplies policy. Auth.AspNetCore maps only registered services under /api/auth. Auth.SqlServer owns locking, keys, foreign keys and row versions. Apply AuthenticationModules, KeyRefill, EnterpriseLifecycle, DirectoryLifecycle, DirectoryAttributes, ManagedScimConnections, VerifiedPhoneNumbers, GuestAccess, SamlSessionIndex, Usernames, TransientSessionCookies, JwtSigningKeys and GenericOAuth in order. Before downgrade, resolve organization-owned keys explicitly because the earlier schema requires a user owner. Test the upgrade on a copy before deployment.

| Table | Scope and invariants |
|---|---|
| JwtSigningKeys | Tenant and key ID, algorithm, public JWK, protected private material, rotation and retirement deadlines |
| GuestSessions | Tenant-bound token hash and absolute expiry. Reusable until expiry or revocation |
| EmailProofs | One protected proof per tenant, address and purpose. A SQL update lock serializes replacement, attempt accounting and consumption |
| ApiKeys | One digest per tenant and key. A check constraint requires one owner, either a local user or an organization ID from the application. Quota, refill and rate checks share one transaction |
| SsoProviders | Tenant and provider ID, protected client configuration, DNS challenge, deadline and activation state |
| SamlReplays | Unique tenant and issuer-bound message digest with an expiration index |
| FederationRequests | Tenant, browser-bound state hash, provider fingerprint, nonce and five-minute expiry. Conditional deletion elects one callback |
| FederationIdentities | Tenant, provider authority and hashed subject. A second unique index prevents duplicate identities per local user and authority |
| ScimConnections | Tenant-scoped directory, unique creation request and terminal retirement state |
| ScimCredentials | Directory-bound hashes, exact scopes and expiry, revocation and last-use times |
| ScimConnectionEvents | Ordered administrative changes with actor and credential IDs |
| ScimUsers | One source per tenant user per directory. At most one source manages the local profile. External IDs are unique within a directory. Active state is independent of administrative suspension |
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

Use scoped IPasswordlessService, IApiKeyService, IEnterpriseService, IScimConnections and IScimService directly. Follow [client binding](using-services.md) for non-HTTP callers. Never share one client scope between users. The existing operation runner binds the tenant, enforces origin and request limits, invokes scoped IPluginGuard implementations in registration order and audits the result. Guards receive tenant ID, operation path and cancellation. A false result vetoes the operation with 403. Guards run before plugin-specific identity checks. Use the permission callback to authorize actual key grants. No general event bus or delivery queue is installed.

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

[Optional Redis caching](security.md#optional-redis-read-caches) can reuse the key permission list after SQL confirms the exact row version. A changed key is read again under the same lock. Revocation, grant checks and quota enforcement remain live.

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

- OIDC uses code flow with PKCE S256, client secret POST by default, pinned JWKS and RS256. Register /sso/callback/{providerId} for GET. Require a verified email, stable subject and matching nonce.
- SAML uses HTTP Redirect for AuthnRequest and HTTP POST for /sso/saml2/sp/acs/{providerId}. Import /sso/saml2/sp/metadata/{providerId}. Configure signed assertions with RSA-SHA256, SHA-256 digest, persistent NameID, email and optional displayName attributes. The ACS shows a same-origin confirmation form. Its POST to /sso/saml2/verify/{providerId} validates the assertion and browser binding. The initial cross-site POST issues no session.

### Tenant provider mapping

Pass the same optional settings to a static `EnterpriseProvider` or an approved `ProviderRegistration`. For example, configure a directory-backed OIDC connection inside the tenant callback.

```csharp
var provider = trustedProvider with
{
    Directory = "staff",
    OidcOptions = new OidcClientOptions(
        Scopes: ["openid", "profile", "email", "employee.read"],
        TokenAuthentication: "client_secret_basic",
        UserInfo: new Uri("https://id.example.test/userinfo")),
    Mapping = new EnterpriseMapping(
        Email: "mailbox", EmailVerified: "mailbox_verified",
        Name: "full_name", DirectoryExternalId: "employee_id",
        Extra: new Dictionary<string, string> { ["team"] = "department" })
};
```

- ID tokens require numeric `iat` and an expiration. The client ID must be an audience. Multiple audiences require `azp` equal to the client ID, and any supplied `azp` must match. Signing keys are cached for ten minutes per tenant, provider policy and endpoint. A signature failure can trigger one refresh after a 30-second cooldown. A failed refresh leaves the previous keys usable until expiry. The cache holds up to 100 entries per service provider.
- OIDC defaults to `openid email profile` and `client_secret_post`. Custom scopes must contain `openid`. A pinned HTTPS UserInfo endpoint makes that response the source for the entire profile. Its `sub` must equal the validated ID token subject. Missing or failed UserInfo rejects the sign-in. The email verification claim must be boolean true. Explicitly configure the corresponding verification claim for a custom email key.
- SAML reads signed attributes. The default email and name keys are `email` and `displayName`. When configured, `EmailVerified` must assert true. Set `NameIdFormat` to request a specific format, advertise it in metadata and require it on responses. Admin first-login binding still requires a persistent NameID.
- Both protocols read exact scalar keys. Configure `FirstName` and `LastName` for a missing display name. `Extra` maps up to 32 host field names to provider string keys. The provisioning hook receives only selected extras, each at most 1,024 characters. These fields confer no permissions.
- By default the directory external ID equals the provider subject. With `DirectoryExternalId`, use a stable directory-controlled attribute. Sign-in requires the active assignment, external ID and directory email to match. The original subject binds on first use and remains fixed on subsequent sign-ins. There is no email fallback.

Review all endpoints, scopes, mappings and verification keys in `EnterpriseOptions.Approve` before accepting managed registrations. Pin the exact UserInfo URL because it receives the bearer access token. Changes to these options invalidate prior policy-bound sessions and pending sign-in requests. Existing configurations retain their defaults.

### Enterprise onboarding

For `POST /sign-in/sso`, supply a provider ID, an email or a domain. Automatic selection requires one enabled provider for the exact domain. A conflict returns 409. An email also becomes an OIDC login hint. The verified response still has to match the provider domain.

#### OIDC

Set `DiscoverOidc = true` and pass null for Login when registering a dynamic provider. Configure `EnterpriseOptions.AllowDiscovery` with specific trusted HTTPS issuers. The back channel fetches the issuer's OpenID configuration without redirects, checks the issuer and pins the authorization, token and JWKS URLs at registration. Use `Approve` to check every resolved endpoint, callback, tenant and trust setting. Re-register to refresh discovery. Set UserInfo separately to opt into fetching a profile.

For `private_key_jwt`, set `OidcOptions = new(TokenAuthentication: "private_key_jwt", KeyId: "current")` and omit ClientSecret. Resolve the client RSA signing certificate with its private key through `EnterpriseOptions.Certificate` by tenant and provider ID. Register its public key with the IdP. The RS256 assertion targets the token endpoint and lasts one minute.

To share a redirect URI, configure Callback to end in `/sso/callback` on the tenant host. Keep the same browser through the exchange. The shared GET uses the browser correlation cookie and the single-use, provider-bound SQL request. In-process callers pass an empty provider ID to CompleteAsync for this route. With `AllowIdpInitiated`, a code without state at the provider-specific callback starts a fresh PKCE exchange. The unsolicited code is discarded.

#### SAML

Supply a trusted `SamlMetadataXml` EntityDescriptor with a matching Issuer and null Login to import Redirect SSO, optional POST logout and up to 16 RSA signing certificates. Authenticate the XML source before registration. Import checks document structure and validity dates but does not verify a metadata signature or refresh it automatically. Inspect imported keys and endpoints in `Approve`. For manual rollover use `SamlOptions.AdditionalSigningCertificatesPem`. Both assertion and logout validation accept overlapping keys.

Set `SamlOptions.SignRequests` or import WantAuthnRequestsSigned to sign the Redirect query with RSA-SHA256. Supply the SP certificate and private key via `Certificate`. The SP metadata advertises signing. Missing signing material blocks the redirect.

Both option records accept `RequestLifetime` (positive, up to an hour, default five minutes) and `ClockSkew` (zero through ten minutes). OIDC defaults to 30 seconds of skew. SAML assertions default to zero. SAML replay reservations cover the allowed skew.

#### Management and provisioning

Use `IProviderManagement.GetAsync` or GET `/sso/providers/{id}` for redacted dynamic provider details. Send a `ProviderUpdate` to UpdateAsync or PATCH the same path. Omitted or null fields retain their values. Supplied option groups replace the group. Use full registration to clear optional settings. Resupply an existing client secret when patching token endpoint, issuer or audience. Each update requires a new DNS proof and disables the prior configuration immediately. Set `EnterpriseOptions.ProviderLimit` to a tenant-specific count. Pending registrations count toward the limit. Static providers and replacements do not consume additional slots.

Set `EnterpriseOptions.ProvisionUserOnEveryLogin = true` to run BeforeCommitAsync for returning SSO users with created set to false. Use idempotent host writes. Rejection rolls back local session or MFA challenge creation.

### SAML options

Supply EnterpriseOptions.Certificate from the host key store. The certificate must include an RSA private key for logout and decryption. The library publishes only the public certificate in metadata. Encrypted assertions use AES-256-GCM with RSA-OAEP SHA-256 and MGF1-SHA256. The decrypted assertion must still carry a valid signature. Enable AllowIdpInitiated explicitly for unsolicited POSTs with empty RelayState and no InResponseTo. This flow lacks SP browser correlation. Require deliberate user confirmation and limit it to trusted IdPs. Assertion IDs are consumed once across instances.

Set Logout to the IdP HTTP POST logout endpoint. POST /sso/saml2/logout/{providerId} starts sign-out from the original browser. Configure /sso/saml2/slo/{providerId} as the service provider POST callback. Both directions use signed messages, an explicit browser form and a configurable response window that defaults to five minutes. The first nonblank `SessionIndex` from the signed assertion is included in outgoing requests. Indexed logout revokes matching sessions and pending challenges for the subject and provider, including older rows without an index. A request without an index revokes all of that subject’s sessions and pending challenges for this provider. Indexes are limited to 256 characters and incoming logout accepts up to 128 indexes.

Apply the `SamlSessionIndex` migration before deploying the updated host, even when SAML is disabled. It adds nullable digests to Sessions and TwoFactorStates. Custom `IProviderStore` implementations must implement `SetSessionIndex` and the updated `RevokeAsync` overload. The signing profile uses RSA-SHA256, SHA-256 digest, exclusive canonicalization and an enveloped signature.

## SCIM group permissions

Group mapping is opt-in. Use the tenant ID, directory ID and immutable local group GUID returned by SCIM. A display name, an external ID or a User profile role cannot grant access. Treat a credential with `scim.groups.write` as a permission administrator for the groups you map.

For example, configure an existing directory to grant Reports view access to members of one group. The application supplies the trusted tenant, directory, group ID and resource owner. Keep the existing AddScim and AddPermissions registrations.

```csharp
using Auth.Abstractions.Plugins;
using Auth.Permissions;
using Auth.Scim;

services.Configure<ScimOptions>(options =>
{
    options.GroupRoles = tenant => tenant == tenantId
        ? [new ScimGroupRole(directoryId, groupId, "report-reader")]
        : [];
});
services.Configure<DirectoryPermissionOptions>(options =>
{
    options.Tenants[tenantId] = new(StringComparer.Ordinal)
    {
        ["report-reader"] = new PermissionGrants(
            new Dictionary<string, int[]> { ["Reports"] = [(int)PermissionAction.View] },
            [supplierId])
    };
});
```

The built-in evaluator checks the current user's active memberships in the bound tenant when the regular permission provider has not granted access. Both the mapping and the role definition must exist. Roles are case sensitive. The existing resource checks still apply to external users. An action from one role cannot use an owner from another. Organization users retain the normal service and action rules. Explicit host grants remain independent.

Removing a membership, deleting a group or deactivating a user removes that contribution. The same role from another active group or directory survives. Reactivation restores retained memberships. Deleting a User removes its memberships. A recreated group requires a new mapping. A disabled managed connection stops contributing immediately, even if cleanup must be retried. The evaluator reads the membership tables on demand, so no new migration or sign-in is required after Phase 6.

### Transactional host permissions

If the application stores its own grants, register one scoped `IScimPermissionReconciler` from `Auth.Abstractions.Plugins`. This hook is separate from the User profile hook. It receives the tenant ID, affected users and the current SQL transaction on User and Group writes. Group replacement includes removed and added members. For each user, replace only the SCIM contributions for that tenant and user. `Sources` identifies each directory, group and role. `Roles` gives the distinct names. An empty list clears the user's SCIM grants. Validate names against the application's own role catalog before granting access.

Enlist application writes in the supplied transaction. Return false to reject the batch with 403. A hook exception returns 503. Both roll back the current resource changes and enlisted writes. With a reconciler installed, a transaction-owned SQL application lock serializes these changes within the tenant. Keep the hook short and use an outbox for external effects. During managed retirement, disabling the connection commits first. A failed cleanup leaves the host copy at the last committed batch. Retry retirement and check the live directory status before relying on a separate copy.

After changing mappings, refresh any host copy with the server-side `IScimConnections.ReconcilePermissionsAsync` method. Use a verified tenant session authorized by `ScimOptions.CanManage`. Each call commits at most 100 distinct users, including retained inactive sources. Pass the returned Next cursor back until it is null. On failure retry from the last committed cursor. Without a reconciler the method returns 409. The built-in evaluator needs no replay.

```csharp
Guid? after = null;
do
{
    var result = await connections.ReconcilePermissionsAsync(after, cancellation);
    if (!result.IsSuccess || result.Value == null)
        throw new InvalidOperationException("SCIM permission replay failed.");
    after = result.Value.Next;
} while (after != null);
```

## Managed SCIM connections

Apply the `ManagedScimConnections` migration before starting the upgraded host, including hosts that only read sessions. It adds the connection catalog, credential fingerprints and event history. Existing static directories keep their data and configuration. A new managed connection gets a separate directory ID. It does not adopt an existing static directory or its accounts by email.

Register the host's tenant administrator and verified domain policies. Both deny access by default. Approve only domains for which that tenant can provision users.

```csharp
services.AddScim(options =>
{
    options.CanManage = (tenant, user) => access.IsDirectoryAdmin(tenant, user);
    options.ApproveDomain = (tenant, domain) => domains.IsVerified(tenant, domain);
    options.MaxActiveCredentials = 2;
});
```

Use an authenticated tenant session with verified email. Catalog operations reject Authorization headers. All paths below are relative to `/api/auth/scim/connections`. Native callers resolve `IScimConnections` in a bound client scope.

| HTTP | Service | Behavior |
| --- | --- | --- |
| POST collection | CreateAsync | Create a directory and its first credential |
| GET collection | ListAsync | List active, disabled and retired connections |
| GET `/{id}` | GetAsync | Read metadata, credential IDs, scopes and timestamps |
| PATCH `/{id}` | UpdateAsync | Rename the connection with a new name |
| POST `/{id}/rotate` | RotateAsync | Issue a new grant with optional immediate replacement |
| POST `/{id}/revoke/{credential}` | RevokeAsync | Invalidate one credential |
| GET `/{id}/events?after=0` | EventsAsync | Read up to 100 changes ordered by sequence |
| DELETE `/{id}` | DecommissionAsync | Permanently retire a directory and reconcile its assignments |

For example, create a connection with a unique request ID and a future absolute deadline. Save the request ID before submitting. Reusing it in the same tenant returns 409 even after retirement. Only successful creation and rotation return the bearer. Transfer it directly to the provisioning client or its secret store. Keep response bodies and authorization headers out of logs.

```csharp
var grant = new ScimGrant(
    [ScimScopes.UsersRead, ScimScopes.UsersWrite, ScimScopes.GroupsRead],
    clock.GetUtcNow().AddDays(30));
var result = await connections.CreateAsync(
    new ScimConnectionCreate(requestId, "HR", verifiedDomain, grant), cancellation);
```

Use the generated connection ID as the SSO provider's Directory when requiring its active assignment. Keep the mailbox domain immutable. To change it, create a separate connection and plan account linking with the host.

### Scopes and rotation

Each grant needs one or more distinct, exact scopes. GET Users and discovery require `scim.users.read`. GET Groups requires `scim.groups.read`. POST, PUT, PATCH and DELETE require `scim.users.write` or `scim.groups.write` for the resource. Write alone cannot list or fetch records. Missing scope returns 403. Unknown, expired or revoked credentials return 401.

Call RotateAsync with `new ScimRotation(grant)` to overlap credentials. Install the new secret, confirm it works, then revoke the old credential by ID. To cut over immediately, pass `new ScimRotation(grant, oldCredentialId)`. Replacement and issuance commit together. The default limit is two active credentials per connection, configurable from 1 through 32. A full connection returns 409. Expired and revoked credentials release slots. Lowering the limit restricts issuance and leaves existing credentials valid until revoked or expired. LastUsed records successful credential recognition at most once every five minutes.

Retirement commits credential revocation and blocks directory access before processing up to 50 users per transaction. It removes memberships and groups, retains local accounts and reconciles other sources through the existing directory hook. If a hook fails or a request is interrupted, repeat DELETE until Completed is populated. Disabled connections stay disabled during retries. History remains available. Downgrading drops this catalog, so retire managed sources and preserve required audit records first.

### Host-managed bearers and OAuth

For a configured directory, the legacy TokenHash grants all four scopes without expiry. Omit it when using only restricted credentials. Supply `ScimDirectory.Credentials` with one `ScimBearer` per fingerprint, scope list and optional deadline. Generate independent secrets with OpaqueToken.Generate and store only OpaqueToken.Hash values. Remove a static grant from configuration to revoke it. Reserve IDs matching `mc-` plus 32 hexadecimal digits and the token prefix `scim_mc_` for managed connections.

For OAuth, configure `ScimOptions.VerifyOAuth` to verify the bearer with the host's authorization server, including issuer, audience, expiry and revocation. Return null on invalid credentials or a `ScimOAuthPrincipal` with the bound tenant ID, a declared directory ID, exact SCIM scopes and expiry. The library checks this principal on each request. Verifier outages return 503. Managed tokens never fall through to OAuth. An OAuth principal cannot create a directory or select a managed connection.

## SCIM

Use /scim/v2 with a directory bearer credential. Discovery includes ServiceProviderConfig, Schemas and ResourceTypes. Users and Groups support GET collection and item, collection POST and item PUT, PATCH and DELETE. Use UTF-8 application/scim+json and If-Match for conditional writes. HTTP writes accept streamed bodies and default to a 1 MiB limit. Authorization precedes document parsing. Lists use startIndex and count, capped at 100 rows. Equality filters support id, externalId and displayName plus userName, emails.value and active on Users.

Schemas and ResourceTypes advertise urn:ietf:params:scim:schemas:extension:enterprise:2.0:User. The extension accepts employeeNumber, costCenter, organization, division, department and manager.value. Manager IDs must resolve inside the same directory. The core profile supports title, userType, locale, preferredLanguage, timezone and all six name fields (formatted, givenName, middleName, familyName, honorificPrefix and honorificSuffix). Use the extension URN as the JSON object key or prefix of a PATCH path.

### Required write schemas

**Upgrade existing clients before deployment.** HTTP and native `IScimService` writes require a `schemas` array. Use exact URNs. Missing, duplicate, unsupported and wrong-resource declarations return HTTP 400 with `invalidValue`. Duplicate attribute names, including case variants, are rejected.

| Write | Required declarations |
|---|---|
| POST or PUT Users | `urn:ietf:params:scim:schemas:core:2.0:User` and, when supplying enterprise data, `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User` |
| POST or PUT Groups | Only `urn:ietf:params:scim:schemas:core:2.0:Group` |
| PATCH Users or Groups | Only `urn:ietf:params:scim:api:messages:2.0:PatchOp` |

A User write with enterprise fields looks like this.

```json
{
  "schemas": [
    "urn:ietf:params:scim:schemas:core:2.0:User",
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
  ],
  "userName": "ada@example.test",
  "externalId": "employee-42",
  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
    "department": "Engineering"
  }
}
```

Keep `userName` as the canonical tenant mailbox. Group writes require a nonblank `displayName`. Members must be users in the same directory. If supplied, member `type` must be `User`.

### PATCH errors and atomicity

The service validates operations in order before saving. A failed operation leaves the resource version, membership and sign-in state unchanged. An empty `Operations` array returns the current resource without saving or invoking reconciliation. A missing `op` defaults to replace.

| Error | Example |
|---|---|
| 400 `invalidSyntax` | Malformed JSON on the HTTP route |
| 400 `invalidValue` | Invalid schema, value or operation |
| 400 `invalidPath` | Unknown attribute or an unqualified enterprise field |
| 400 `mutability` | Editing id, schemas or meta, removing a required name, or changing an assigned User externalId |
| 400 `noTarget` | Remove without a path |
| 409 `uniqueness` | Duplicate active source |
| 412 | Stale If-Match |

### Typed values and filtered PATCH

Each directory stores its own emails (up to 20), phoneNumbers, addresses, roles and entitlements (up to 10 each). Types are case-insensitive and unique within a collection. Only one entry may be primary. Emails require a valid address and default to the first entry as primary. Keep at least one email. A User POST or PUT requires `userName` in the configured domain, even with a primary email. Subsequent contact edits leave the login address unchanged. Role and entitlement values are profile data and grant no permissions.

Send this document to `PATCH /api/auth/scim/v2/Users/{id}` with the current ETag in `If-Match`.

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    { "op": "Replace", "path": "phoneNumbers[type eq \"work\"].value", "value": "+15005550002" },
    { "op": "Replace", "path": "addresses[type eq \"work\"].postalCode", "value": "94105" },
    { "op": "Remove", "path": "roles[primary eq true]" }
  ]
}
```

A selector accepts equality on type, primary or value where present. Add or replace can create a missing typed entry. A remove with no match leaves the collection unchanged. Single-element arrays are accepted for scalar replacements. The path limit is 1,024 characters. The serialized additional profile is limited to 65,535 characters. A failed operation rolls back the entire PATCH. PUT replaces the profile and clears omitted optional fields.

Filter users by any email with `emails.value eq "ada@example.test"` or a work address with `emails[type eq "work"].value eq "ada@example.test"`. Select subfields with `attributes=emails.value,name.middleName` or omit them with `excludedAttributes=addresses.streetAddress`.

Filters accept up to ten equality terms joined by and within 4,096 characters. Example `active eq true and department eq "Platform"`. Use attributes or excludedAttributes for field selection. The filter scope follows the local Better Auth collection parser. Arbitrary boolean expressions and substring operators are unsupported.

Set userName to the canonical mailbox and externalId to the exact, stable IdP subject. The same tenant user can have one record per directory. Membership changes accept local user IDs, up to 1,000 per group. Configure positive limits on `ScimOptions`. The defaults are `MaxPatchDocumentBytes = 1048576`, `MaxPatchOperations = 2000`, `MaxPatchTargets = 4000` and `MaxPatchPathLength = 1024`. Targets count supplied attributes and array items across the document. Oversized payloads return 413. Excess operations or targets return 400 with `tooMany`, and oversized paths return 400 with `invalidPath`. Only explicitly mapped groups can grant application permissions.

Configure each static directory in `ScimOptions.ForTenant`. The defaults are shown below.

```csharp
new ScimDirectory(id, domain, tokenHash,
    ManageLinkedProfile: false, PurgeCreatedAccount: false)
```

- A directory owns the local name and email for users it creates. Linked accounts retain their local profile unless the tenant grants ownership at first link. Only one source may own that profile. Each directory reads its own profile.
- Setting `active=false` keeps the visible record and memberships. The affected directory loses its sessions. Other active directories keep access. Losing the last active source revokes all sessions, device trust and personal keys. Reactivation preserves administrator suspension.
- DELETE hides the source and removes its group memberships and manager references. By default the account and inactive source data remain, reserving the directory username, external ID and any profile ownership. Enable `PurgeCreatedAccount` only for permanent deletion of an account created by that directory with no other sources, including retained ones. Admin-created accounts always survive.
- POST with the same case-sensitive external ID in the same directory restores an inactive or deleted source with its original user ID. An active duplicate returns 409. Email alone cannot restore access. Without an external ID use PATCH to reactivate before deletion. Deleted sources without a stable ID require manual recovery.

See the [parity tracker](../../docs/operation-parity.md#preview-13-modules) before deployment. Run `sh tests/keycloak.sh` for live OIDC and SAML sign-in against a disposable Keycloak realm, or `sh tests/keycloak.sh --release` for the complete release suite with that realm. Run from better-auth-dotnet with Docker, OpenSSL, Python 3, curl and a restored solution. The script creates temporary credentials, pins a localhost TLS certificate inside the test client, binds only to loopback and stops the container on exit. The provider fixture enables signed assertions and authentication statements. The test submits Keycloak login forms and checks the application HTTP callbacks, session cookies and replay rejection. It covers public JIT and a separate admin-only tenant with JIT, password login and SCIM assignment disabled. For each protocol it checks denial before provisioning, admin creation without a password, initial binding and repeat sign-in to the same account. Direct dotnet test runs skip this fixture unless AUTH_TEST_ISSUER is set by the script. Logout, encryption, unsolicited login, TXT verification and SCIM use controlled test fixtures. Validate each production provider and run an independent security review before deployment.

## Guest Access

Use this optional ASP.NET Core plugin for public forms with dynamic dropdowns. Every guest of an active tenant may call **every** guest-enabled endpoint in that tenant. Review each lookup for public fields and eligible rows. Validate submitted values again against the current tenant. A dropdown selection is untrusted input.

Reference `Auth.GuestAccess` alongside `Auth.AspNetCore` at the same version and apply the `GuestAccess` migration after `VerifiedPhoneNumbers`. Keep the normal `Auth` session scheme as the default. Add the following to a host that already calls `AddAuth`, `AddAuthentication("Auth").AddAuthSession()`, `UseAuthentication` and `UseAuthorization`.

```csharp
using Auth.GuestAccess;

// Before builder.Build()
builder.Services.AddAuthGuestAccess();

// After app.MapAuth()
app.MapGuestAccess();
app.MapGet("/ratings", () => Results.Ok(new[] { 1, 2, 3, 4, 5 })).AllowGuest();
app.MapPost("/feedback", SaveFeedback).AllowGuest();
```

For MVC use action attributes on an authorized controller. Keep the rest of the controller private.

```csharp
[Authorize]
[ApiController]
[Route("feedback")]
public sealed class FeedbackController : ControllerBase
{
    [AllowGuest, HttpGet("ratings")]
    public IActionResult Ratings() => Ok(new[] { 1, 2, 3, 4, 5 });

    [AllowGuest, HttpPost]
    public async Task<IActionResult> Save([FromBody] int rating, [FromServices] AuthDb db,
        CancellationToken cancellation)
    {
        if (rating is < 1 or > 5) return BadRequest();
        var tenant = Guid.Parse(User.FindFirst("tenant_id")!.Value);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"INSERT dbo.Feedback (TenantId, Rating) VALUES ({tenant}, {rating})", cancellation);
        return NoContent();
    }
}
```

The example uses the application's own feedback table, `Auth.SqlServer` and `Microsoft.EntityFrameworkCore`. Register and map controllers normally. Use `[AllowGuest]` for both reads and writes. Keep `[AllowAnonymous]` off these actions because it bypasses authorization. Named, role and scheme-specific authorization attributes deny guest access. Valid user sessions take priority on guest-enabled endpoints. Invalid user credentials must be cleared before using a guest session.

### Browser requests

Start once on the tenant's HTTPS origin. The server returns 204 and a host-only Secure, HttpOnly, SameSite=Strict cookie. Send the custom header on start, end and guest writes. Browsers supply Origin for these writes. A reverse proxy must validate the external origin before translating it to the trusted backend origin.

```js
const headers = { "X-Guest-Access": "1" };
const started = await fetch("/api/auth/guest/start", { method: "POST", headers });
if (!started.ok) throw new Error("Guest access unavailable");
const ratings = await fetch("/feedback/ratings");
if (!ratings.ok) throw new Error("Unable to load ratings");
const choices = await ratings.json();

// Run when the visitor clicks Save.
async function submit(rating) {
  return fetch("/feedback", {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(rating)
  });
}
```

Starting again revokes the presented guest cookie, including for other tabs sharing it. To abandon the form, POST to `/api/auth/guest/end` with the same header. Session tokens never enter JavaScript. The guest principal has authentication type `Auth.Guest` and a tenant claim only. It has no user ID, roles or regular session.

### Repeated submissions

The same session can read and submit repeatedly until it expires, is replaced or is revoked. Guest Access checks the credential and rate limits on each request. The application controls transactions, validation and duplicate prevention. If a form must accept only one submission per applicant, enforce that business rule in the application.

### Limits

The default absolute `Lifetime` is 30 minutes, configurable from one second to one day. Each tenant and remote address gets five starts and five ends per ten minutes (`StartLimit`), 60 lookups per minute (`ReadLimit`) and ten write attempts per minute (`SubmitLimit`). Configure these through `AddAuthGuestAccess(options => ...)`. Throttling returns 429 and Retry-After. Configure trusted forwarded headers behind a proxy or visitors may share its limits. The server stores token fingerprints and removes up to 64 expired rows for that tenant on issuance.

Anyone can request a new session. Use business uniqueness constraints, verification or bot protection where repeated submissions from fresh sessions would cause harm.

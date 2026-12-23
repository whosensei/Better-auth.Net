# Auth.Enterprise

Connect a tenant to an approved OIDC or SAML identity provider.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Enterprise](../../src/Auth.Enterprise/Auth.Enterprise.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddEnterprise`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Use a test provider and reject a callback bound to another tenant.

## Enterprise SSO

Complete [module registration](modules.md) first. Tenant routes use the `/api/auth` prefix.


## Register a provider

Static EnterpriseProvider entries are trusted host configuration. For dynamic providers use IProviderManagement with a verified interactive session. CanManage checks tenant and actor. Approve must validate the entire registration against an independent allowlist including issuer, exact HTTPS destinations, callback, tenant domain, directory and intended grant policy. It runs again on each provider load. Never accept arbitrary registration URLs. DNS ownership alone cannot authorize internal network requests.

POST /sso/register issues a 24-hour challenge. Publish Value as TXT at Host, then POST /sso/verify-domain/&#123;id&#125;. Re-registering replaces the configuration, invalidates its previous challenge and disables sign-in until verified again. POST /sso/delete-provider/&#123;id&#125; removes trust. Dynamic and static provider IDs must be distinct. The resolver uses system DNS by default. ResolveTxt permits an application-owned resolver. Static providers still require independent domain verification.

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

## Start sign-in

GET /sso/providers supports a domain query. POST /sign-in/sso with providerId returns a URL to navigate to in the initiating browser. Starting another exchange replaces its correlation cookie. The callback returns the ordinary sign-in outcome. Exclude identity callbacks and their bodies, queries, cookies and authorization headers from request logs.

- OIDC uses code flow with PKCE S256, client secret POST by default, pinned JWKS and RS256. Register /sso/callback/&#123;providerId&#125; for GET. Require a verified email, stable subject and matching nonce.
- SAML uses HTTP Redirect for AuthnRequest and HTTP POST for /sso/saml2/sp/acs/&#123;providerId&#125;. Import /sso/saml2/sp/metadata/&#123;providerId&#125;. Configure signed assertions with RSA-SHA256, SHA-256 digest, persistent NameID, email and optional displayName attributes. The ACS shows a same-origin confirmation form. Its POST to /sso/saml2/verify/&#123;providerId&#125; validates the assertion and browser binding. The initial cross-site POST issues no session.

## Tenant provider mapping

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

- OIDC defaults to `openid email profile` and `client_secret_post`. Custom scopes must contain `openid`. A pinned HTTPS UserInfo endpoint makes that response the source for the entire profile. Its `sub` must equal the validated ID token subject. Missing or failed UserInfo rejects the sign-in. The email verification claim must be boolean true. Explicitly configure the corresponding verification claim for a custom email key.
- SAML reads signed attributes. The default email and name keys are `email` and `displayName`. When configured, `EmailVerified` must assert true. Set `NameIdFormat` to request a specific format, advertise it in metadata and require it on responses. Admin first-login binding still requires a persistent NameID.
- Both protocols read exact scalar keys. Configure `FirstName` and `LastName` for a missing display name. `Extra` maps up to 32 host field names to provider string keys. The provisioning hook receives only selected extras, each at most 1,024 characters. These fields confer no permissions.
- By default the directory external ID equals the provider subject. With `DirectoryExternalId`, use a stable directory-controlled attribute. Sign-in requires the active assignment, external ID and directory email to match. The original subject binds on first use and remains fixed on subsequent sign-ins. There is no email fallback.

Review all endpoints, scopes, mappings and verification keys in `EnterpriseOptions.Approve` before accepting managed registrations. Pin the exact UserInfo URL because it receives the bearer access token. Changes to these options invalidate prior policy-bound sessions and pending sign-in requests. Existing configurations retain their defaults.

## Enterprise onboarding

For `POST /sign-in/sso`, supply a provider ID, an email or a domain. Automatic selection requires one enabled provider for the exact domain. A conflict returns 409. An email also becomes an OIDC login hint. The verified response still has to match the provider domain.

### OIDC

Set `DiscoverOidc = true` and pass null for Login when registering a dynamic provider. Configure `EnterpriseOptions.AllowDiscovery` with specific trusted HTTPS issuers. The back channel fetches the issuer's OpenID configuration without redirects, checks the issuer and pins the authorization, token and JWKS URLs at registration. Use `Approve` to check every resolved endpoint, callback, tenant and trust setting. Re-register to refresh discovery. Set UserInfo separately to opt into fetching a profile.

For `private_key_jwt`, set `OidcOptions = new(TokenAuthentication: "private_key_jwt", KeyId: "current")` and omit ClientSecret. Resolve the client RSA signing certificate with its private key through `EnterpriseOptions.Certificate` by tenant and provider ID. Register its public key with the IdP. The RS256 assertion targets the token endpoint and lasts one minute.

To share a redirect URI, configure Callback to end in `/sso/callback` on the tenant host. Keep the same browser through the exchange. The shared GET uses the browser correlation cookie and the single-use, provider-bound SQL request. In-process callers pass an empty provider ID to CompleteAsync for this route. With `AllowIdpInitiated`, a code without state at the provider-specific callback starts a fresh PKCE exchange. The unsolicited code is discarded.

### SAML

Supply a trusted `SamlMetadataXml` EntityDescriptor with a matching Issuer and null Login to import Redirect SSO, optional POST logout and up to 16 RSA signing certificates. Authenticate the XML source before registration. Import checks document structure and validity dates but does not verify a metadata signature or refresh it automatically. Inspect imported keys and endpoints in `Approve`. For manual rollover use `SamlOptions.AdditionalSigningCertificatesPem`. Both assertion and logout validation accept overlapping keys.

Set `SamlOptions.SignRequests` or import WantAuthnRequestsSigned to sign the Redirect query with RSA-SHA256. Supply the SP certificate and private key via `Certificate`. The SP metadata advertises signing. Missing signing material blocks the redirect.

Both option records accept `RequestLifetime` (positive, up to an hour, default five minutes) and `ClockSkew` (zero through ten minutes). OIDC defaults to 30 seconds of skew. SAML assertions default to zero. SAML replay reservations cover the allowed skew.

### Management and provisioning

Use `IProviderManagement.GetAsync` or GET `/sso/providers/{id}` for redacted dynamic provider details. Send a `ProviderUpdate` to UpdateAsync or PATCH the same path. Omitted or null fields retain their values. Supplied option groups replace the group. Use full registration to clear optional settings. Resupply an existing client secret when patching token endpoint, issuer or audience. Each update requires a new DNS proof and disables the prior configuration immediately. Set `EnterpriseOptions.ProviderLimit` to a tenant-specific count. Pending registrations count toward the limit. Static providers and replacements do not consume additional slots.

Set `EnterpriseOptions.ProvisionUserOnEveryLogin = true` to run BeforeCommitAsync for returning SSO users with created set to false. Use idempotent host writes. Rejection rolls back local session or MFA challenge creation.

## SAML options

Supply EnterpriseOptions.Certificate from the host key store. The certificate must include an RSA private key for logout and decryption. The library publishes only the public certificate in metadata. Encrypted assertions use AES-256-GCM with RSA-OAEP SHA-256 and MGF1-SHA256. The decrypted assertion must still carry a valid signature. Enable AllowIdpInitiated explicitly for unsolicited POSTs with empty RelayState and no InResponseTo. This flow lacks SP browser correlation. Require deliberate user confirmation and limit it to trusted IdPs. Assertion IDs are consumed once across instances.

Set Logout to the IdP HTTP POST logout endpoint. POST /sso/saml2/logout/&#123;providerId&#125; starts sign-out from the original browser. Configure /sso/saml2/slo/&#123;providerId&#125; as the service provider POST callback. Both directions use signed messages, an explicit browser form and a configurable response window that defaults to five minutes. Logout revokes all local sessions and pending challenges for that subject and provider. It does not target individual SessionIndex values. The signing profile uses RSA-SHA256, SHA-256 digest, exclusive canonicalization and an enveloped signature.

## Host provisioning hooks

Register one scoped implementation of `IUserProvisioningHooks` from `Auth.Abstractions.Plugins`. The auth runner creates a fresh dependency injection scope for each operation. The same object handles resolution, validation and SQL writes in that scope. Without registration the existing flows continue unchanged.

```csharp
builder.Services.AddScoped<IUserProvisioningHooks, EmployeeProvisioning>();
```

### Execution order

1. **ResolveAsync** receives a verified OIDC or SAML identity, or a validated SCIM User POST. Return `IdentityResolution.Default`, `IdentityResolution.Reject` or `IdentityResolution.Existing(userId)`. A selected user must exist in this tenant. A failed selection never falls back to account creation. A returning SSO sign-in includes `BoundUserId`. The resolver may reject it but cannot redirect it.
2. **BeforeCreateAsync** runs for a new user after the built-in registration checks. Return a display name of 1–200 characters or null to reject. Fetch HR data here, before the database transaction. Admin creation, password signup, accepted password invitations, social signup, email OTP and magic links also call this hook. Use `Source` to distinguish flows. A password signup address is unverified.
3. **BeforeCommitAsync** runs after the account or first enterprise link has been saved within the transaction. The argument `created` is false for links. Use the assigned ID to save host data. Return false to roll back. Returning SSO sign-ins repeat this step with created set to false when you enable `EnterpriseOptions.ProvisionUserOnEveryLogin`. SCIM updates and group mutations skip this step. A successful provisioning step may still require MFA.

Explicit rejections return HTTP 403. Hook exceptions return 503 without exposing exception text. Cancellation propagates. A failed transaction does not publish a session. Existing one-use authentication proofs remain consumed. Only writes enlisted in the supplied SQL transaction roll back. Do not commit or dispose that transaction. For external writes or notifications, store an outbox record in the transaction and process it after commit.

### Employee lookup example

The host supplies `IEmployeeDirectory`, `Employee` and `IEmployeeProfiles`. Lookups must be tenant-scoped and validate the directory or issuer against the host's trusted configuration. The SCIM profile exposes employee number, department, manager and other supported fields. The SSO input exposes the issuer, provider, verified subject, email and display name. No bearer secrets, passwords or raw tokens are supplied.

```csharp
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using System.Data.Common;

sealed class EmployeeProvisioning(IEmployeeDirectory hr, IEmployeeProfiles profiles)
    : IUserProvisioningHooks
{
    private Employee? employee;

    public async ValueTask<IdentityResolution> ResolveAsync(
        ProvisioningRequest request, CancellationToken ct)
    {
        employee = request.Source == ProvisioningSource.Scim
            ? await hr.ByEmployeeNumberAsync(request.TenantId, request.Directory,
                request.Profile?.EmployeeNumber, ct)
            : await hr.BySubjectAsync(request.TenantId, request.ProviderId,
                request.Issuer, request.Subject, ct);

        if (employee is not { Active: true }) return IdentityResolution.Reject;
        if (employee.UserId is not Guid id) return IdentityResolution.Default;
        if (request.Source == ProvisioningSource.Scim && !employee.AllowDirectoryAdoption)
            return IdentityResolution.Reject;
        return IdentityResolution.Existing(id);
    }

    public ValueTask<string?> BeforeCreateAsync(
        ProvisioningRequest request, CancellationToken ct) =>
        ValueTask.FromResult<string?>(employee?.DisplayName ?? request.Name);

    public async ValueTask<bool> BeforeCommitAsync(
        ProvisioningRequest request, Guid userId, bool created,
        DbTransaction transaction, CancellationToken ct)
    {
        if (employee == null) return true;
        return await profiles.UpsertAsync(request.TenantId, userId,
            employee.BranchId, employee.DepartmentId, transaction, ct);
    }
}
```

In this example the lookup runs during resolution because the host needs the HR result to choose an account. Move the lookup to `BeforeCreateAsync` when only new users need it. With ADO.NET create the command from `transaction.Connection` and set `command.Transaction = transaction`. With EF Core use the same connection and enlist the host context with `UseTransactionAsync`. An independent database or HTTP service cannot share this local transaction.

### Identity ownership

- **SSO** keeps tenant-wide first-login and JIT policies. An explicit selection can match a corporate alias to an admin-provisioned account under the same trusted domain. It cannot claim an address owned by someone else, mark a different address verified, replace a binding, override suspension or bypass an active SCIM assignment. A missing directory assignment fails before resolution. `ProvisioningRequest.Subject` carries the original IdP subject. `DirectoryExternalId` carries the configured SCIM identifier when mapped. Read explicitly selected string fields from `Attributes` in the resolution hook. A first mapped directory binding invokes the transaction hook with `created = false`.
- **SCIM** creates a user by default. Return `IdentityResolution.Existing(userId)` only after validating the directory identity. A first link requires an unsuspended admin-created or already directory-managed user in this tenant, an exact canonical local email match and a stable external ID. A pending invitation alone is insufficient. Existing SSO bindings remain recorded. The first directory takes control of sign-in and revokes previous sessions and personal keys. Only active directory assignments can then authenticate the user.
- **Portable hosts** supply a transaction-aware `IProvisioningPipeline`. Custom stores must implement `IDirectoryStore.FindSourceAsync` including retained sources, enforce `DirectoryWrite` policy in `SaveAsync` and match the verified directory email and subject in `IFederationStore.ResolveDirectoryAsync`. Implement `IFederationStore.HasBindingAsync` to check for any prior subject for that tenant, provider and owner.

## Read directory attributes

For a SCIM User POST, inspect `request.Profile?.Attributes` during resolution or creation. The same typed data appears on the previous and current profiles during reconciliation. Each `DirectoryValue` represents a contact, address, role or entitlement. Use `Type` and `Primary` to select a value. Treat these as directory data. Only the canonical username participates in sign-in and linking. Roles and entitlements grant no application permissions.

## Reconcile directory changes

Implement the optional `IUserProvisioningHooks.ReconcileDirectoryAsync` to synchronize host records on every SCIM User write. The SQL store calls it after saving changes, before the first-link or creation callback and before commit. For User and Group permission changes use the separate [transactional permission hook](scim.md#transactional-host-permissions). Return false to roll back the entire operation, including revocations. Use the supplied transaction for host writes.

`DirectoryChange.Previous` is null on creation or a new link. `Current` is null on DELETE. Use `ActiveDirectories` to decide whether access remains, `ManagesProfile` to identify profile authority and `AccountRemoved` to distinguish permanent removal. A POST restoring a retained or inactive source supplies `BoundUserId` to resolution and sets `Reprovisioned` during reconciliation. It skips both creation callbacks.

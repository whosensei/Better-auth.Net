# Register optional modules

Use [AddPhoneNumber](passwordless.md#phone-authentication) to enable phone credentials independently of email sign-in.

The portable modules depend on Auth.Core and Auth.Abstractions. The application selects packages and supplies policy. Auth.AspNetCore maps only registered services under /api/auth. Auth.SqlServer owns locking, keys, foreign keys and row versions. Apply AuthenticationModules, KeyRefill, EnterpriseLifecycle, DirectoryLifecycle, DirectoryAttributes, ManagedScimConnections, VerifiedPhoneNumbers and GuestAccess in order. Before downgrade, resolve organization-owned keys explicitly because the earlier schema requires a user owner. Test the upgrade on a copy before deployment.

| Table | Scope and invariants |
|---|---|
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

Register the modules after AddAuth. Register AddAuthSecurity for request and delivery limits. Supply AddCredentialEmails with a real transport. Keep the data protection key ring persistent, protected and shared across instances. The snippets assume host-owned policy functions and a secret store. The SQL fixture (`tests/Auth.IntegrationTests/AuthFixture.cs`) gives a working registration using test credentials.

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

Use scoped IPasswordlessService, IApiKeyService, IEnterpriseService, IScimConnections and IScimService directly. Follow [client binding](services.md) for non-HTTP callers. Never share one client scope between users. The existing operation runner binds the tenant, enforces origin and request limits, invokes scoped IPluginGuard implementations in registration order and audits the result. Guards receive tenant ID, operation path and cancellation. A false result vetoes the operation with 403. Guards run before plugin-specific identity checks. Use the permission callback to authorize actual key grants. No general event bus or delivery queue is installed.


See [guest access](guest-access.md) for public forms.

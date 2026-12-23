# Auth.ApiKeys

Issue scoped API credentials with quotas and expiration.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.ApiKeys](../../src/Auth.ApiKeys/Auth.ApiKeys.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddApiKeys`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Check a permitted operation, a missing grant and a revoked key.

## API keys

Complete [module registration](modules.md) first. Tenant routes use the `/api/auth` prefix.


Use a verified interactive session for owner operations. POST /api-key/create accepts name, permissions, expiresIn seconds, quota and optional metadata text. Only the create response includes the secret. GET /api-key/list and /api-key/get?id=… return metadata. POST /api-key/update accepts id and changed fields. POST /api-key/delete takes id. POST /api-key/delete-all-expired-api-keys cleans the current caller's expired keys.

## Organization ownership

For named policies supply ApiKeyOptions.Configurations. The default policy comes from ForTenant. Send configId when creating a key. A policy with OrganizationOwned enabled also requires organizationId. ManagedOrganizations receives tenant ID, actor ID and operation (create, get, list, update or delete). It returns the organization IDs that actor can administer. OrganizationGrant receives tenant ID, organization ID, configuration ID and permissions. Check that the organization is active in this tenant and authorizes those grants. Both hooks deny by default. Back them with the application's current organization directory. Keep organization IDs stable and revoke keys before removing an organization.

GET /api-key/list defaults to personal keys. Pass organizationId to select an authorized organization and configId to narrow either list. The verification principal carries ConfigId and exactly one of UserId and OrganizationId. Policies must distinguish the two. The ApiKey scheme emits config_id plus either a name identifier or organization_id. Removing the manager does not revoke an organization's keys.

## Optional permission cache

Enable `AuthRedisOptions.CacheApiKeys` to reuse permission lists only when the locked SQL row version matches. Revocation and permission edits apply on the next verification. Each use still checks the current host policy, owner status and SQL budget. See [Redis options](redis.md#optional-redis-read-caches).

## Enforce grants and quotas

Set Authorize to check the entire grant against current permissions at creation, permission changes and verification. By default only empty grants are permitted. MaxQuota caps the initial budget. Configure both RefillSeconds and RefillAmount to reset finite budgets on the next eligible use. Permissions are exact, case-sensitive strings. Never put secrets in names or metadata.

```csharp
var result = await keys.VerifyAsync(rawKey, ["reports.read"], cancellation);
if (result.Value is not { } principal) return Results.StatusCode(result.StatusCode);
return await reports.ReadAsync(principal.TenantId, principal.UserId, principal.OrganizationId, cancellation);
```

Alternatively select the ApiKey scheme explicitly on the endpoint and require the scope claim in an authorization policy. The scheme reads X-Api-Key and charges a valid key before ASP.NET policy evaluation. Use one verification path per request. A key does not grant access to user session management.

# Auth.Permissions

Authorize a tenant user for a service action.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Permissions](../../src/Auth.Permissions/Auth.Permissions.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddPermissions`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Try the same endpoint with and without the grant. Check cross-tenant denial.

## Permissions

This plugin is optional. For sign-in alone, use the [session scheme](integration.md) and your existing authorization policies. Registering the plugin makes permission checks available. You choose the endpoints and actions explicitly.

## Protect a reports endpoint

Reference Auth.Permissions (`src/Auth.Permissions/Auth.Permissions.csproj`) in the consuming application. The plugin depends on Auth.Core and the ASP.NET Core shared framework. The host owns service names, group membership and resource lookups.

```csharp
using Auth.Permissions;
using Auth.Permissions.Groups;

// Before builder.Build()
builder.Services.AddPermissions();
builder.Services.Configure<GroupPermissionOptions>(builder.Configuration.GetSection("Permissions"));

// After builder.Build(), before app.Run()
app.MapGet("/reports", () => Results.Ok(new[] { "Activity" }))
    .RequirePermission("Reports", PermissionAction.View);
```

To cache application grants, implement `IVersionedPermissionProvider` and enable `AuthRedisOptions.CachePermissions`. Read the current grant version from the authoritative store on every check. Change it atomically whenever membership, service actions or owner scopes change. Never reuse a version for a different grant set. Reject unavailable revision reads. The evaluator still checks ownership for every resource. See [Redis options](redis.md#optional-redis-read-caches).

The standalone provider accepts reloadable configuration. Tenant and member keys are GUIDs. This example grants an org member view, create and edit.

```json
{
  "Permissions": {
    "Tenants": {
      "11111111-1111-1111-1111-111111111111": [
        {
          "Members": { "22222222-2222-2222-2222-222222222222": [] },
          "Services": { "Reports": [1, 2, 3] }
        }
      ]
    }
  }
}
```

Replace the first GUID with the tenant ID and the second with an internal user's ID from the protected account route. Try GET `/reports` signed out (401), signed in as the member (200), then signed in as a member without grants (403). Keep these checks on the server even if your UI hides unavailable actions.

## Choose the action for a save

A POST can create, update or approve a record. Use the action that matches the business operation. For a save that handles both new and existing records, resolve the operation against tenant-scoped data and check the required action before writing.

| Call | Where authorization happens |
| --- | --- |
| Browser calls three APIs | Each protected endpoint checks its own policy. A later denial cannot undo earlier commits. |
| One endpoint calls three C# services | ASP.NET Core checks the endpoint once. Internal method calls do not trigger middleware. |
| A service makes another HTTP request | The target checks the credentials on that request. Decide which identity may call it. |

For example, when invoice creation always deducts stock, the backend can derive the deduction from validated invoice lines. Keep direct inventory edits separately protected. If business policy requires both grants, check both before writing. This helper handles internal users with unscoped grants. It assumes the Auth scheme authenticated the request.

```csharp
using Auth.Core.Users;
using Auth.Permissions;

static async Task<bool> CanSaveAsync(HttpContext http, PermissionEvaluator permissions)
{
    var user = http.Features.Get<TenantUser>();
    if (user is null) return false;
    var ct = http.RequestAborted;
    return await permissions.AllowsAsync(user, "Invoices", PermissionAction.Create,
               cancellationToken: ct)
        && await permissions.AllowsAsync(user, "Inventory", PermissionAction.Edit,
               cancellationToken: ct);
}
```

Return 403 for a signed-in user when the helper returns false. Use one application transaction for related writes in the same database. The permission check does not create a transaction or roll back another API call.

## Use your own groups

For existing group data use `builder.Services.AddPermissions<ApplicationPermissionProvider>()` with an IPermissionProvider (`src/Auth.Permissions/IPermissionProvider.cs`) implementation. Query by tenant and user on each request. Return one grant set per group so permissions cannot cross group ownership boundaries. IDs are 1 view, 2 create, 3 edit and 4 delete.

External access requires a resource resolver. Return a ResourceScope containing the actual tenant, subtype and owner ID. For supplier users, the matching group must include the supplier ID in its member array. For invited users, use the invitation scope ID. A missing scope denies external access. For record endpoints load ownership from trusted storage. For lists filter the database query by the same tenant and owner. See the supplier collection (`samples/Auth.Server/SupplierReports.cs`).

Register more external subtypes with `builder.Services.Configure<ExternalUserOptions>(options => options.Types.Add("partner"))`. Public sign-up always creates an org user. Classification confers no grants on its own.

## SCIM directory roles

Configure [SCIM group permissions](scim.md#scim-group-permissions) to add grants from active directory memberships. Use `DirectoryPermissionOptions.Tenants` to define exact role names, services, actions and external owners. Existing provider grants remain independent. Reconcile a host-owned permission table with the [transactional permission hook](scim.md#transactional-host-permissions).

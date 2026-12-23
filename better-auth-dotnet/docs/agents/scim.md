# Auth.Scim

Provision directory users, group memberships and lifecycle changes.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Scim](../../src/Auth.Scim/Auth.Scim.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddScim`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Provision and deactivate a test user. Check that directory access ends without affecting another tenant.

## SCIM provisioning

Complete [module registration](modules.md) first. Tenant routes use the `/api/auth` prefix.


See [host provisioning hooks](enterprise.md#host-provisioning-hooks) to fetch employee data, reject a User POST or explicitly adopt an existing account.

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

## Connect a directory

Use /scim/v2 with a directory bearer credential. Discovery includes ServiceProviderConfig, Schemas and ResourceTypes. Users and Groups support GET collection and item, collection POST and item PUT, PATCH and DELETE. Use application/scim+json, a known content length up to 1 MiB and If-Match for conditional writes. Lists use startIndex and count, capped at 100 rows. Equality filters support id, externalId and displayName plus userName, emails.value and active on Users.

## Check directory access

Supply the directory token through the environment. Request a single page before enabling synchronization.

```sh
curl --fail-with-body --get 'https://one.example.test:7043/api/auth/scim/v2/Users' \
  -H "Authorization: Bearer $SCIM_TOKEN" \
  -H 'Accept: application/scim+json' \
  --data-urlencode 'startIndex=1' --data-urlencode 'count=10'
```

Check that the returned users belong to the expected directory. If the list is empty, verify the directory assignment before importing users.

## Map profile fields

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

## Manage the user lifecycle

Set userName to the canonical mailbox and externalId to the exact, stable IdP subject. The same tenant user can have one record per directory. Membership changes accept local user IDs, up to 1,000 per group. PATCH accepts up to 100 operations. Only explicitly mapped groups can grant application permissions.

Configure each static directory in `ScimOptions.ForTenant`. The defaults are shown below.

```csharp
new ScimDirectory(id, domain, tokenHash,
    ManageLinkedProfile: false, PurgeCreatedAccount: false)
```

- A directory owns the local name and email for users it creates. Linked accounts retain their local profile unless the tenant grants ownership at first link. Only one source may own that profile. Each directory reads its own profile.
- Setting `active=false` keeps the visible record and memberships. The affected directory loses its sessions. Other active directories keep access. Losing the last active source revokes all sessions, device trust and personal keys. Reactivation preserves administrator suspension.
- DELETE hides the source and removes its group memberships and manager references. By default the account and inactive source data remain, reserving the directory username, external ID and any profile ownership. Enable `PurgeCreatedAccount` only for permanent deletion of an account created by that directory with no other sources, including retained ones. Admin-created accounts always survive.
- POST with the same case-sensitive external ID in the same directory restores an inactive or deleted source with its original user ID. An active duplicate returns 409. Email alone cannot restore access. Without an external ID use PATCH to reactivate before deletion. Deleted sources without a stable ID require manual recovery.

See the parity tracker (`../../docs/operation-parity.md`) before deployment. Run `sh tests/keycloak.sh` for live OIDC and SAML sign-in against a disposable Keycloak realm, or `sh tests/keycloak.sh --release` for the complete release suite with that realm. Run from better-auth-dotnet with Docker, OpenSSL, Python 3, curl and a restored solution. The script creates temporary credentials, pins a localhost TLS certificate inside the test client, binds only to loopback and stops the container on exit. The provider fixture enables signed assertions and authentication statements. The test executes the login forms and real code exchange, then checks local identity creation and replay rejection. Logout, encryption, unsolicited login, TXT verification and SCIM use controlled test fixtures. Validate each production provider and run an independent security review before deployment.

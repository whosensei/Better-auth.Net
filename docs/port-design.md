# .NET authentication port

Design baseline for Better Auth 1.7.30. Product and package names remain open. The original source is in ../better-auth-main. This document records requirements and proposed implementation choices before coding.

## Product boundary

Ship an embeddable NuGet library and a standalone ASP.NET Core host that consumes it. Use .NET 10 LTS, C# 14, a custom authentication domain, ASP.NET Core authentication and policy handlers, EF Core 10 and SQL Server. Supply a Next.js TypeScript SDK, sample app and server-side integration. Preserve compatible HTTP paths, payloads, cookies and error semantics where practical. Record divergences in contract tests.

The web app provisions tenants through platform SuperAdmin operations. Support creating, configuring, suspending and deleting tenants, provisioning administrators, managing users, accessing business data, impersonating users, revoking sessions and inspecting audit logs. The host implements business-data operations through explicit authorization policies. Proposed platform entry point is a reserved admin subdomain with independent platform identities and sessions. Record actor, effective user, target tenant, operation, outcome and time for privileged actions. Impersonation should be time limited, visible, revocable and attributable to the original actor.

## Request and data boundaries

1. Resolve a registered subdomain under the configured parent domain using validated host information and explicitly trusted proxies. Reject unknown or inactive tenants. Reserve platform routes for the administrative host.
2. Create immutable request-scoped tenant context. Resolve global defaults and tenant overrides per request. Support provider credentials, password and MFA policies, session lifetime, registration options, permitted domains, delivery settings and branding. Expose only public login options to Next.js. Enforce settings on the server, including callbacks. Bind OAuth state and return URLs to the initiating tenant.
3. Authenticate a host-scoped cookie session or validate a JWT and its tenant and session binding. Use host-only cookies. Scope recovery links, verification records, MFA, rate limits, caches, background jobs and token exchanges to the tenant.
4. Evaluate effective permissions and resource ownership on the server. Apply the same checks to API calls, SSR and delegated operations. Log administrative context switches.

Use the application's existing SQL Server database with a separate auth schema. Keep application-owned business records and groups in their existing tables. Use a dedicated migrations history in auth, reviewed EF migrations, generated deployment SQL and an optional CLI. Coordinate existing key types and table ownership before the first migration.

| Proposed data | Integrity rule |
|---|---|
| Tenants, settings and provider registrations | Unique normalized subdomain in the platform namespace. One provider configuration per tenant and provider key |
| Users | Unique (TenantId, NormalizedEmail), and filtered tenant-specific unique indexes on optional normalized usernames and phones |
| Accounts | Unique (TenantId, ProviderId, ProviderAccountId) for external identities |
| Sessions, refresh tokens, MFA and recovery records | Composite (TenantId, UserId) references to users. Independent credentials, verification, lockout and revocation |
| Verifications | Tenant, purpose, subject and token binding. Consume one-time values atomically |
| Supplier association | Resolve supplier membership within the tenant from the application. Validate tenant and supplier on resource access |
| Platform identities and audit | Explicit platform scope. Tenant operations always identify a target tenant |

Use EF query filters, write validation and database constraints together. Scope raw SQL and bulk operations explicitly. Use tenant keys in business uniqueness constraints and globally unique opaque technical IDs. Race-test conflicting inserts. Keep platform operations separate from tenant queries.

## Application-owned authorization

```mermaid
flowchart TD
    Admin[Platform SuperAdmin] -->|manages| Tenant
    Tenant --> Org[Org user]
    Tenant --> External[External user]
    External --> Supplier[Supplier user]
    External --> Invited[Invited participant]
    External --> Other[Other external subtypes]
```

Both user categories belong directly to the tenant. The existing `is_external` flag distinguishes `org_user` (false) from `external_user` (true). For external users, the application supplies an extensible subtype such as `supplier` or `invited`. The flag alone cannot establish supplier membership. An invited participant can belong to the tenant without a supplier. SuperAdmin requires an explicit platform identity.

The application decides roles and handles multiple-role membership. Users inherit permissions from groups. Subtypes determine which resource scope applies. They grant no service actions on their own.

Provide a replaceable effective-permission provider and a built-in provider for standalone installations. The application adapter reads current group-derived grants using tenant and user identity. The standalone provider can store tenant groups, memberships and service grants. Avoid a second copy of application memberships. Leave group combination rules to the application provider.

Example effective grants

```json
{"Service A":[1,2,3],"Service B":[1,2,3,4],"Service C":[1]}
```

Action IDs are discrete values. 1 means view, 2 create, 3 edit and 4 delete. Match the requested action exactly. Missing grants deny access. Preserve service keys. Support custom actions through registration.

For every protected request, check tenant, effective service action and resource scope. Proposed supplier default limits supplier users to their supplier's records, including list, export and write operations. Derive supplier scope from authoritative membership. A supplier can have multiple users. For invited participants, apply the application-defined invitation scope. Deny subtype-specific access when the required scope is missing. The application supplies resource ownership and may impose narrower policies for org users.

For immediate permission changes, query authoritative grants on each protected request initially. A committed removal must deny the next request even with an existing cookie or JWT. Fail closed if the provider is unavailable. Any later cache needs a synchronously checked version. Next.js permission helpers control UI visibility only.

## Implementation sequence

1. Map applicable upstream cases and freeze initial contract fixtures. Confirm existing user, supplier and group keys, effective grant lookup and platform bootstrap. Choose a package name before publishing.
2. Create solution, SDK workspace, sample hosts and CI. Establish SQL Server migrations and tenant isolation tests before adding credentials.
3. Deliver a vertical slice from platform tenant creation to initial user provisioning, login, effective permission checks and logout through Next.js. Demonstrate two tenants with the same email and different credentials.
4. Add recovery, verification, account management, session lifecycle, JWT and refresh, MFA, Google and Microsoft with distinct tenant policies. Exercise all registration modes including invitation-only.
5. Complete remaining applicable plugins, enterprise protocols, CLI and SDK coverage. Gate releases on the [verification plan](verification.md) and documented parity exceptions.

## Development API policy

During development, change public contracts and update all in-repository consumers, tests and documentation together. Remove superseded interfaces and routes. Introduce compatibility layers only for a specific agreed requirement. Preserve migration history for existing development databases.

## Implementation sequence after native services

The embedded API uses scoped C# services and optional web routes. The [plugin boundary](../better-auth-dotnet/docs/using-services.md#portable-plugins) separates MFA and Social from the ASP.NET Core host and SQL Server. Plugin assemblies depend on Auth.Core and Auth.Abstractions. The host supplies client state, audit, authorization and session issuance. Store implementations share one operation scope and transaction with the host. See [execution and transaction boundaries](../better-auth-dotnet/docs/using-services.md#execution-and-transactions).

1. Audit events and authentication history, including tenant and platform actor attribution.
2. Resolve the [operation decision queue](operation-parity.md#decision-queue) before expanding into new plugins. Track application JWT and provider OAuth lifecycles independently.
3. Hooks and extension contracts.
4. Production email delivery.
5. Magic links and passwordless email OTP.
6. API keys.
7. Enterprise SSO with tenant-specific SAML 2.0 and OIDC federation, followed by SCIM provisioning and deprovisioning. Track these separately from Google and Microsoft social login.
8. Release automation, packaging and performance validation.

Review security and applicable upstream behaviours in every phase. See the [preview 13 scope and limitations](../better-auth-dotnet/docs/modules.md) for the implemented enterprise flows and outstanding work.

# Enterprise parity review • 19 December 2026

Baseline is the local Better Auth 1.7.30 checkout. Scope covers SSO, SCIM, organizations and related access controls. This is a comparison of the bundled implementations. A host can supply additional features. Production code and tenant policies were unchanged.

## Enterprise follow-up

- [OIDC tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/FederationTests.cs) cover multiple audiences, authorized party, required issue time, key rotation with changed and reused key IDs, cooldown and refresh failure.
- [SAML logout tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/SamlLifecycleTests.cs) check outgoing SessionIndex, mismatched and matching inbound indexes and replay. See [module guidance](../better-auth-dotnet/docs/modules.md) for the required SamlSessionIndex migration.
- [SCIM validation](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimValidationTests.cs) covers configurable document, operation, target and path limits and bundled Entra filtered replacements. [Lifecycle tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimTests.cs) exercise Okta-style username checks and Google-style deletion with and without suspension. These use local HTTP fixtures. Tenant boundaries, canonical mailboxes, retained accounts and stable external IDs remain deliberate choices.

## Phase 5 validation recheck

[SCIM validation tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimValidationTests.cs) and the paired HTTP rerun supersede the Phase 4 validation findings. The original 35 requests now match on 30 statuses and 29 sets of compared fields, up from 26 and 23. An expanded sequence of 59 requests matched on 52 statuses and 51 sets of fields. Counts include dependent requests and measure only these fixtures.

| Case | Better Auth 1.7.30 and .NET after Phase 5 |
|---|---|
| PATCH id and active=false together | 400 mutability, active remains true on GET |
| Unknown path | 400 invalidPath |
| Remove without a path | 400 noTarget |
| Missing schemas, undeclared enterprise attributes, duplicate schema, wrong PatchOp schema or absent userName | 400 invalidValue |
| Empty Operations array | 200 |

The port keeps additional equality filters, an email-shaped tenant username, stable external IDs and retained identity restoration. Changing an assigned User externalId now returns 400 mutability. The expanded sequence also showed stricter rejection of a replacement missing its value and an unknown top-level POST property. Upstream accepted both requests. See the [write contract](../better-auth-dotnet/docs/modules.md#required-write-schemas) for caller changes.

## Historical recheck after Phase 4

On 19 December the local 1.7.30 suites passed 779 SSO, 415 SCIM and 373 organization tests, with one upstream TODO. The .NET release passed 250 tests with zero skips, including live Keycloak. [Verification details](verification.md#enterprise-parity-recheck) distinguish the separate suites from the paired requests.

### Matched SCIM HTTP results

The same ordered sequence of 35 authenticated SCIM v2 requests ran against the upstream memory adapter and disposable .NET SQL Server. Each fixture used its own resource IDs and credentials. Upstream identity resolution returned `create`. The port used default account retention. **26 requests matched HTTP status, and 23 matched all compared fields.** These counts describe this sequence only. Several requests verify effects of earlier writes. Compared fields were status, scimType, totalResults, userName, active, emails, phoneNumbers, roles, addresses and whether restoration reused the ID. The probes did not compare complete response bodies, generated IDs, headers or timestamps.

| Request | Better Auth | .NET | Assessment |
|---|---|---|---|
| POST a basic User, work phone, work address, role, two typed emails or entitlement | 201 | 201 | The earlier profile gaps are closed for these payloads |
| Equality on userName, work email or secondary email | 200, one match | 200, one match | Work-email lookup now passes |
| Bundled filtered replacements for work phone, work postal code and primary role | 200 | 200 | Selected values matched |
| Pathless remove, malformed email after deactivation, remove sole primary email, duplicate phone types | 400 | 400 | Matching errors. The malformed email rolled back deactivation in both |
| Replace primary email and select nested fields | 200 | 200 | Selected SCIM response fields matched. Local login behavior was outside this comparison |
| PATCH unknown top-level field | 400 invalidPath | 400 invalidValue | Correct the error classification |
| PATCH read-only id alone or together with active=false | 400 mutability | 200 | Fixed in Phase 5. The earlier port ignored the id operation and applied the other changes |
| GET immediately after that mixed PATCH | active=true | active=false | Confirmed persisted difference |
| POST without schemas or with undeclared enterprise extension | 400 invalidValue | 201 | Port accepts both shapes. Both accept a declared extension |
| Compound AND filter, department or URN-qualified department | 400 invalidFilter | 200 | Additional port filters |
| PATCH a previously assigned externalId | 200 | 409 uniqueness | Port deliberately pins the directory identifier. The HTTP error masks the store's mutability reason |
| DELETE, then GET | 204, 404 | 204, 404 | Resource disappears in both |
| POST the original payload after DELETE | 201, different ID | 201, same ID | Retention policy and upstream resolver differ |
| POST non-email userName with a valid primary email | 201 | 400 | Port requires a canonical tenant mailbox |

Reproduce the priority case by creating an active disposable user, sending this PATCH to its resource URL and reading the same resource again.

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    {"op":"Replace","path":"id","value":"wrong"},
    {"op":"Replace","path":"active","value":false}
  ]
}
```

[The port parser](../better-auth-dotnet/src/Auth.Scim/Attributes.cs) previously skipped read-only fields in both full documents and PATCH. [The HTTP adapter](../better-auth-dotnet/src/Auth.AspNetCore/Plugins/ScimRoutes.cs) previously translated all conflicts to uniqueness. Compare [upstream PATCH tests](../better-auth-main/packages/scim/src/scim-user-patch.test.ts) and [schema conformance](../better-auth-main/packages/scim/src/schema-conformance.test.ts).

### Remaining work after Phase 5

1. Validate the managed SCIM lifecycle against deployment IdPs.
2. Validate the deployment’s role allowlist and resource ownership rules before enabling group grants.
3. Validate [enterprise onboarding](../better-auth-dotnet/docs/modules.md#enterprise-onboarding) against each deployment's IdPs. The port requires host approval of discovered endpoints and imported trust settings.
4. Decide whether multi-organization memberships, teams, active organization selection and dynamic role administration belong in the host or library.

The SSO and organization gaps above come from source and test review. The paired requests cover SCIM Users. Keycloak provided live SSO interoperability. No live Entra, Okta or Google provisioning run was performed.

## Phase 7 group permissions

[Upstream role projection](../better-auth-main/packages/scim/src/projection.ts) and its [tests](../better-auth-main/packages/scim/src/scim-projection.test.ts) track contributions by source. The port [reads active memberships](../better-auth-dotnet/src/Auth.SqlServer/Plugins/DirectoryRoles.cs) at authorization time and accepts explicit tenant, directory and local group IDs. It does not copy grants into session claims or a second authorization table. Hosts can mirror contributions with a transactional reconciler and replay changes in bounded batches. [SQL integration tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimPermissionTests.cs) cover overlapping grants, rollback, concurrent changes, managed retirement, external resource checks and pagination.

## Phase 1 update

The findings below describe the original baseline. The port now includes [shared account creation hooks](../better-auth-dotnet/docs/provisioning.md), custom SSO and SCIM resolution, explicit adoption of eligible admin accounts and transactional host writes. Phase 7 adds opt-in group-to-role mappings.

## Phase 2 update

[Directory lifecycle tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/DirectoryLifecycleTests.cs) and [HTTP tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimTests.cs) cover multi-source access, explicit linking, profile authority, transactional reconciliation and restoration. The port scopes each source to tenant and directory, retains accounts by default and requires a stable external ID for automatic restoration. Email alone cannot select a local account. Only the sole creating directory can opt into permanent removal. These rules supersede the original SCIM findings below.

## Phase 3 update

[SCIM attribute tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimAttributeTests.cs) exercise typed email, phone, address, role and entitlement data, richer names, work-email filtering, projection, atomic PATCH and replacement through SQL-backed HTTP. The original comparison table below predates these changes. See [upstream Entra cases](../better-auth-main/packages/scim/src/scim-entra-conformance.test.ts) and [User PATCH cases](../better-auth-main/packages/scim/src/scim-user-patch.test.ts). The port keeps the canonical tenant mailbox as the login address even when a primary contact changes. PATCH retains the existing 100-operation limit. No live vendor SCIM certification is implied.

## Phase 4 update

[Provider mapping tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/EnterpriseMappingTests.cs) cover tenant-level claim mapping, UserInfo subject checks and a separate SCIM external ID. [Managed provider tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/EnterpriseLifecycleTests.cs) exercise approved registration. Compare [upstream OIDC](../better-auth-main/packages/sso/src/oidc.test.ts) and [SAML](../better-auth-main/packages/sso/src/saml.test.ts). The port keeps the signed subject fixed, accepts explicitly selected scalar fields, and leaves application grants to the host.

## Historical verification before Phases 1–4 (17 December)

- The port passed 31 module, administration and permission tests plus both live Keycloak cases. The latter use SQL Server, Keycloak, HTTP clients and local ASP.NET test hosting. They cover both JIT and an admin-only tenant with JIT and directory binding off. The second flow checks rejection before provisioning, password-free account creation, initial binding, repeat login, session identity and callback replay for OIDC and SAML.
- Better Auth passed 779 SSO, 415 SCIM and 373 organization tests (1,567 total). One organization test for removing the sole owner’s creator role is marked TODO. The additional status probe was excluded from these counts. Vitest used dev-source resolution with local PostgreSQL and MongoDB containers. The upstream and .NET suites have different granularity and exercise their own implementations. Test counts cannot establish a percentage of feature parity.
- The matched probes used authenticated SCIM v2 HTTP calls with the same user payloads and filters. The upstream memory adapter and the port's SQL Server adapter used separate disposable fixtures. The table measures response status, not full response equality.

| Request | Better Auth | Port | Meaning |
|---|---:|---:|---|
| Create User with core schema and email as userName | 201 | 201 | Basic provisioning |
| Add one work phone number | 201 | 400 | Unsupported profile field |
| Add one work address with locality | 201 | 400 | Unsupported profile field |
| Add roles with value staff | 201 | 400 | Profile data only, independent of access grants |
| Add two emails, work primary and home secondary | 201 | 400 | Port requires one address matching userName |
| Add department but omit enterprise URN from schemas | 400 | 201 | Port accepts undeclared extension. Upstream accepted the declared version |
| Filter by userName equality | 200 | 200 | Basic lookup |
| Filter by `emails[type eq "work"].value` equality | 200 | 400 | Entra compatibility gap |
| Filter by `active eq true and userName eq "baseline@example.test"` | 400 | 200 | Additional filter support in the port |

Evidence includes [profile tests](../better-auth-main/packages/scim/src/scim-profile.test.ts), [filter tests](../better-auth-main/packages/scim/src/scim-filter-interoperability.test.ts), [port parser](../better-auth-dotnet/src/Auth.Scim/Attributes.cs) and [port field mapping](../better-auth-dotnet/src/Auth.Scim/ScimFields.cs).

## Source comparison and recommended order

### 1. Directory provisioning and host data

- Both sides have SCIM discovery, User and Group CRUD, membership updates, pagination, attribute selection and enterprise fields. The port has department, division, organization, cost center, employee number and manager. Support for a field does not imply identical schema validation or PATCH semantics.
- Both implementations support custom resolution, explicit linking, profile ownership and transactional reconciliation. The port requires a host decision to link an eligible account. The host chooses trusted groups and the permitted actions for each role.
- Multiple independent sources can provision the same user. DELETE retains the account by default. The last active source controls loss of access. Reprovisioning matches a stable external ID within the same tenant and directory.
- Typed values, filtered PATCH and work-email equality are covered by the Phase 3 tests. Live vendor provisioning remains unverified.
- [Phase 6](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimConnectionTests.cs) adds managed directory creation, metadata, rename, overlapping rotation, expiry, exact scopes, revocation, events and retryable retirement. Host-verified OAuth selects a predeclared tenant directory. The port reserves managed identifiers and uses a tenant administrator session and approved domain. It does not dynamically create a directory from an OAuth principal. Retirement retains local accounts and processes source cleanup in SQL batches.
- The port supports ETags and If-Match. Upstream discovery advertises ETags as unsupported. Neither side advertises bulk or sorting. Avoid treating those as parity gaps.

Sources include [SCIM options](../better-auth-main/packages/scim/src/configuration.ts), [identity tests](../better-auth-main/packages/scim/src/scim-identity-resolution.test.ts), [projection tests](../better-auth-main/packages/scim/src/scim-projection.test.ts), [managed connections](../better-auth-main/packages/scim/src/managed-connections.ts), [upstream discovery](../better-auth-main/packages/scim/src/discovery.ts), [port SCIM configuration](../better-auth-dotnet/src/Auth.Scim/ScimExtensions.cs) and [SQL persistence](../better-auth-dotnet/src/Auth.SqlServer/Plugins/DirectoryStore.cs).

### 2. Enterprise sign-in and provider administration

- The port supports tenant-specific providers, DNS verification, OIDC code flow with PKCE, SP- and IdP-initiated SAML, encrypted assertions and bidirectional POST logout. Its pre-created account workflow can stay tenant-wide. SCIM-backed providers require an active directory assignment.
- Upstream exposes resolveUser, provisionUser, provisionUserOnEveryLogin, profile mapping and organization/role assignment. The port supports explicit claim and attribute mappings, resolution on each sign-in and a separate SCIM identifier. Directory checks remain mandatory.
- The port selects one exact verified domain by email or domain, or accepts a provider ID. Ambiguous matches require explicit selection. Organization slug selection and application redirect policies remain host concerns.
- OIDC supports issuer-approved discovery at registration, private_key_jwt with host RSA keys, shared callbacks and opt-in state-free initiation that restarts PKCE. SAML supports trusted metadata import, overlapping keys, signed Redirect requests, skew and request lifetimes.
- Dynamic provider detail and partial updates require management authorization. Each update renews DNS verification. Limits count dynamic registrations per tenant. Transactional repeat provisioning is opt-in. See [onboarding tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/EnterpriseOnboardingTests.cs).

Sources include [upstream SSO options](../better-auth-main/packages/sso/src/types.ts), [sign-in](../better-auth-main/packages/sso/src/routes/sso.ts), [provider administration](../better-auth-main/packages/sso/src/routes/providers.ts), [port OIDC](../better-auth-dotnet/src/Auth.Enterprise/Oidc.cs), [SAML](../better-auth-dotnet/src/Auth.Enterprise/Saml.cs), [sign-in](../better-auth-dotnet/src/Auth.Enterprise/EnterpriseService.cs) and [provider management](../better-auth-dotnet/src/Auth.Enterprise/ProviderManagement.cs).

### 3. Organizations and adjacent capabilities

The port has isolated tenant users, platform administration, invitations, suspensions, impersonation, auditing, MFA, organization API keys and host-defined permissions. Better Auth also models memberships across organizations, active organization and team selection, team CRUD, member roles and dynamic role administration. SCIM Groups alone do not create application teams or grant permissions in the port. Decide whether to keep those responsibilities in the host. They can coexist with tenant-wide authentication policies.

The port's login and JWT features do not provide the full upstream OAuth authorization server or passkey packages. These adjacent features were inventoried only. Detailed OAuth server, API key, passkey and MFA parity was outside the executed suites.

Sources include [organization routes](../better-auth-main/packages/better-auth/src/plugins/organization/routes), [host permission provider](../better-auth-dotnet/src/Auth.Permissions/IPermissionProvider.cs), [tenant administration](../better-auth-dotnet/docs/tenant-administration.md) and [module guide](../better-auth-dotnet/docs/modules.md).

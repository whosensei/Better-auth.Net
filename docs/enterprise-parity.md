# Enterprise parity review • 17 December 2026

Baseline is the local Better Auth 1.7.30 checkout. Scope covers SSO, SCIM, organizations and related access controls. This is a comparison of the bundled implementations. A host can supply additional features. Production code and tenant policies were unchanged.

## Phase 1 update

The findings below describe the original baseline. The port now includes [shared account creation hooks](../better-auth-dotnet/docs/provisioning.md), custom SSO and SCIM resolution, explicit adoption of eligible admin accounts and transactional host writes. Multi-source directory ownership, lifecycle callbacks for later changes and automatic group-to-role mapping remain separate work.

## Verification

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
- Upstream supports custom identity resolution, explicit linking, choosing who manages the profile, transaction-bound reconciliation and role projection. The port's default store directly creates a user. Bringing an existing admin-created account under SCIM management needs an explicit adoption path. Add a host callback to resolve application data, approve linking or reject the request before committing. Test rollback with a required HR field missing.
- Upstream tracks multiple independent sources, decommissioning and reprovisioning. In the port, SCIM DELETE removes the underlying auth user. Deactivation revokes sessions and API credentials. Decide retention and how to preserve the user ID before enabling directory takeover of existing accounts.
- Add typed multi-value attributes and filtered PATCH operations alongside the work-email filter. Test full create, read, update and removal with Entra, Okta and Google payloads. No live vendor certification was performed.
- The port uses one configured bearer hash per directory. Upstream supports overlapping credentials, expiry, separate user/group read/write scopes, an OAuth verifier and managed connection creation, rotation, revocation and retirement. The port lacks the equivalent managed lifecycle.
- The port supports ETags and If-Match. Upstream discovery advertises ETags as unsupported. Neither side advertises bulk or sorting. Avoid treating those as parity gaps.

Sources include [SCIM options](../better-auth-main/packages/scim/src/configuration.ts), [identity tests](../better-auth-main/packages/scim/src/scim-identity-resolution.test.ts), [projection tests](../better-auth-main/packages/scim/src/scim-projection.test.ts), [managed connections](../better-auth-main/packages/scim/src/managed-connections.ts), [upstream discovery](../better-auth-main/packages/scim/src/discovery.ts), [port SCIM configuration](../better-auth-dotnet/src/Auth.Scim/ScimExtensions.cs) and [SQL persistence](../better-auth-dotnet/src/Auth.SqlServer/Plugins/DirectoryStore.cs).

### 2. Enterprise sign-in and provider administration

- The port supports tenant-specific providers, DNS verification, OIDC code flow with PKCE, SP- and IdP-initiated SAML, encrypted assertions and bidirectional POST logout. Its pre-created account workflow can stay tenant-wide. SCIM-backed providers require an active directory assignment.
- Upstream exposes resolveUser, provisionUser, provisionUserOnEveryLogin, profile mapping and organization/role assignment. The port has fixed matching and profile handling. Its SCIM lookup expects externalId to equal the provider subject. Offer a host mapping when those identifiers differ without permitting email fallback for deactivated directory users.
- Upstream can select a provider by email, domain, organization slug or provider ID. The port can list providers by domain and begins login by provider ID. It lacks equivalent shared callback and application redirect controls.
- OIDC currently pins endpoints, requests openid/email/profile, uses client_secret_post and validates RS256 ID tokens. Upstream also offers discovery, UserInfo retrieval, configurable scopes, client_secret_basic, private_key_jwt and custom claims.
- SAML currently uses explicit endpoints, one IdP certificate, fixed attributes and unsigned redirect AuthnRequests. Upstream offers metadata XML import, overlapping certificates, request signing, configurable NameID, attribute mapping, algorithms, skew and request lifetimes. These matter for onboarding and certificate rotation. Retain strict validation defaults.
- The port can register or replace, verify, list and delete. Replacement requires renewed verification. Upstream additionally exposes provider detail, targeted updates, domain challenge requests, configurable provider limits and a mutation guard. The port has host approval and encrypted stored settings. The exact management APIs differ.

Sources include [upstream SSO options](../better-auth-main/packages/sso/src/types.ts), [sign-in](../better-auth-main/packages/sso/src/routes/sso.ts), [provider administration](../better-auth-main/packages/sso/src/routes/providers.ts), [port OIDC](../better-auth-dotnet/src/Auth.Enterprise/Oidc.cs), [SAML](../better-auth-dotnet/src/Auth.Enterprise/Saml.cs), [sign-in](../better-auth-dotnet/src/Auth.Enterprise/EnterpriseService.cs) and [provider management](../better-auth-dotnet/src/Auth.Enterprise/ProviderManagement.cs).

### 3. Organizations and adjacent capabilities

The port has isolated tenant users, platform administration, invitations, suspensions, impersonation, auditing, MFA, organization API keys and host-defined permissions. Better Auth also models memberships across organizations, active organization and team selection, team CRUD, member roles and dynamic role administration. SCIM Groups alone do not create application teams or grant permissions in the port. Decide whether to keep those responsibilities in the host. They can coexist with tenant-wide authentication policies.

The port's login and JWT features do not provide the full upstream OAuth authorization server or passkey packages. These adjacent features were inventoried only. Detailed OAuth server, API key, passkey and MFA parity was outside the executed suites.

Sources include [organization routes](../better-auth-main/packages/better-auth/src/plugins/organization/routes), [host permission provider](../better-auth-dotnet/src/Auth.Permissions/IPermissionProvider.cs), [tenant administration](../better-auth-dotnet/docs/tenant-administration.md) and [module guide](../better-auth-dotnet/docs/modules.md).

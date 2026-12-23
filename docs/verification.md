# Port coverage and release criteria

[Design baseline](port-design.md) · [Operation review](operation-parity.md) · [Source tracker](upstream-tests.csv)

The tracker covers 536 files ending in .test.ts or .spec.ts and 12 additional shared suites and helpers. Initial dispositions come from paths. The rows measure inventory, not completed case review. For each source, enumerate individual behaviors including parameterized cases, record target test names and intentional deviations, then attach a passing CI result or an exclusion reason. Review shared suites once and track applicable SQL Server variants. A passing upstream test alone cannot demonstrate tenant isolation.

## Auth flow benchmarks — 2026-12-22 UTC

The opt-in Release [benchmark](auth-benchmarks.md) passed with disposable SQL Server 2022 and Redis 7. The final run measured 11,056 operations. For one pass over 42 sequential operations, Redis counters plus tenant caching reduced average SELECTs from 170 to 119 and total SQL commands from 322.45 to 192. Median summed time fell from 560.66 to 482.23 ms. [CSV results](auth-benchmarks.csv) include individual options and eight concurrent requests per wave.

The normal Release integration run filtered by `FullyQualifiedName~Redis` passed nine tests with no skips, covering live policy, permission and revocation checks, outage behavior, counters, activity and challenge consumption.

## Redis grants, challenges and activity — 2026-12-22 UTC

The Release solution run passed 109 unit, 16 architecture, 6 plugin and 243 integration tests. Three live Keycloak cases were skipped. The six focused cases also passed after adding expiry, unversioned-provider and challenge removal assertions.

[RedisFeatureTests.cs](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RedisFeatureTests.cs) passed six focused cases with disposable SQL Server and Redis 7. A SQL-only host issued, edited, disabled and revoked keys while another verified them with caching enabled. Checks covered host policy changes, suspension, expiry, tenant isolation, concurrent quota use and Redis interruption. Grant tests covered live revision changes, missing revisions, external ownership, unversioned providers and metric labels. Challenge tests covered concurrent callbacks, removal, purpose, issuer and expiry. A five-minute last-seen interval deferred the two-minute write, recorded activity at five minutes and preserved sign-out.

The local Release comparison alternated 20 warm verifications per configuration with one permission and SQL counters. Both paths made 20 locked key reads. SQL alone retrieved the permissions column 20 times. Redis retrieved it zero times from SQL. Median elapsed times were 10.90 ms for SQL alone and 12.40 ms for Redis. Two focused runs also showed higher median latency with Redis. These measurements are diagnostic and include host processing. SQL alone is the default.

EF found no pending model changes. The isolated SQL-only package consumer passed without Redis dependencies. Mintlify validation, link checks and the Studio production web build passed. Desktop and mobile Chrome passed 26 checks with all Redis options and a five-minute last-seen interval and 26 with SQL defaults. The selection included guest access, sessions, bearer credentials, application tokens, profile changes, account recovery, Google and generic OAuth with simulated provider responses.

## Optional Redis read caches — 2026-12-22 UTC

[RedisReadTests.cs](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RedisReadTests.cs) exercised SQL Server and Redis 7. A warm authorized profile request without enterprise providers used two EF reader commands with both caches and Redis counters. One checked the active tenant, its row version and provider presence. The other checked session eligibility and read the profile version. This compares with three readers for the same request using Redis counters alone. Cold fills add reads. The counts exclude non-query writes and do not measure latency.

A second host using SQL alone changed the profile, credential version, suspension, MFA requirement, password policy, tenant activation and provider list, then signed out. Subsequent requests saw the committed changes with warm entries. The tests covered cookie and application bearer revocation, tenant isolation, swapped and invalid cache payloads, and Redis interruption with SQL counters.

The full Release run passed 109 unit, 16 architecture, 6 plugin and 236 integration tests, with three live Keycloak cases skipped. One new integration case initially used a bearer issued by a different test host with an independent signing key. After correcting the test issuer, all 15 focused security and migration tests passed in Release, including that case.

The EF migration check passed. EF reported no pending model changes and the reviewed forward SQL adds one non-null rowversion to auth.Users. The migration ran on fresh and upgraded disposable databases. The isolated SQL-only package consumer passed without Redis dependencies. The Studio build and Mintlify validation and link checks passed. Desktop and mobile Chrome passed 18 cases with both caches and Redis counters enabled and 18 with SQL alone.

## Optional Redis counters — 2026-12-22 UTC

The Release solution run passed 109 unit, 16 architecture, 6 plugin and 235 integration tests. Three live Keycloak cases were skipped. The isolated package consumer passed without Redis dependencies.

The focused security and guest run passed 19 tests with disposable SQL Server and Redis 7 containers. [RedisTests.cs](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RedisTests.cs) covers concurrent reservations across hosts, tenant and platform isolation, matched and stale clears, expiry, sign-in success, lockout, disconnected Redis and a cold start without Redis connectivity.

On the authorized profile test endpoint, the EF interceptor counted seven reader commands with a fresh GetSessionAsync call, four with GetRequestSessionAsync and SQL counters, and three with GetRequestSessionAsync and Redis counters. The session query count fell from two to one. These counts exclude non-query writes such as audit inserts and do not measure latency.

The Studio web build passed. On isolated databases, desktop and mobile Chrome passed 18 cases with Redis and 18 using SQL counters. The selection included bearer login, profile, credentials, sessions, renewal, JWT, guest access and basic authentication. Repeating tests against an already used fixture triggered the configured guest submission limit. Mintlify validation and broken-link checks passed.

## Sliding tenant sessions — 2026-12-21 UTC

Passed 109 unit, 15 architecture and 6 plugin tests. Two targeted SQL Server runs passed 43 session, bearer, username and directory lifecycle cases and 7 additional JWT-related cases. Coverage included concurrent renewals, the absolute deadline, browser-only cookies, logout, refresh proof expiry after cookie renewal and an upgrade from the historical schema. Reviewed the forward SQL and verified that EF reported no pending model changes.

The Studio production build passed. Desktop and mobile Chrome passed 14 cases with the administration fixture and 4 with signed bearer enabled, including the overlapping cross-tab case. Short runs used three-second renewal intervals and eight-second access tokens. Mintlify validation and broken-link checks passed on Node 22. These targeted runs excluded the full release and live Keycloak suites.

## Enterprise parity follow-up — 2026-12-20 UTC

`sh tests/keycloak.sh --release` passed 295 tests with zero skips (89 unit, 185 integration, 15 architecture and 6 plugin). This included the disposable Keycloak OIDC and SAML flows and SQL Server migrations. All 14 production assemblies exceeded the 90% line coverage gate. Auth.Enterprise reached 97.32%, Auth.Scim 98.66% and Auth.SqlServer 97.71%. Package checks and the isolated consumer passed. EF reported no pending model changes.

The extended [logout test](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/SamlLifecycleTests.cs) subsequently passed separately with additional assertions for unindexed logout and cancellation of pending MFA. The [SCIM provider cases](enterprise-parity.md#enterprise-follow-up) use local fixtures. This run did not repeat the upstream suites, paired HTTP comparison or live SaaS provisioning.

## Reusable Guest Access

After removal of single-use submissions, seven guest integration tests passed, including repeated writes with one credential, revocation, origin enforcement and throttling. All 89 unit, 15 architecture and six plugin tests passed. The Next.js build, four desktop and mobile guest and account checks, Mintlify validation and link checks passed. Earlier transaction and single-use results below are historical.

## Guest Access with application-owned transactions — 2026-12-20 UTC

After removing the guest save transaction, all eight guest SQL integration tests passed, including application-controlled rollback, concurrent claims and independent handler transactions. The targeted run covered 96.87% of Auth.GuestAccess lines. All 89 unit, 15 architecture and six plugin tests passed. The Next.js build, four guest and account Playwright checks, Mintlify validation and link checks passed. The full release run below predates this change.

## Guest Access initial release checks — 2026-12-20 UTC

- The release run passed 89 unit, 15 architecture, 6 portable plugin and 181 SQL integration tests. The two live Keycloak cases skipped there both passed separately with `sh tests/keycloak.sh`. All production assemblies exceeded 90% line coverage. Auth.GuestAccess reached 98.64%.
- [Guest tests](../better-auth-dotnet/tests/Auth.IntegrationTests/GuestAccessTests.cs) covered MVC and Minimal APIs, tenant isolation, user credential precedence, origin and header checks, expiry, rotation, revocation, throttling and rollback. Six concurrent requests committed one application row. The existing upgrade test and fresh fixture migrations passed. EF reported no pending model changes.
- Package creation and identity checks passed. The final console consumer initially lacked routing services. After adding `AddRouting()` to the console host, `dotnet run --project samples/Auth.Consumer -c Release --no-restore` passed against the isolated packages.
- Mintlify validation and broken-link checks passed with Node 22. The Next.js build and four Chrome Playwright runs passed across desktop and mobile for `guest.spec.ts` and `auth.spec.ts` against a disposable SQL database.

## Phone authentication

On 20 December 2026, `sh tests/keycloak.sh --release` passed all 285 tests with zero skips (89 unit, 176 integration, 6 plugin and 14 architecture). This included live Keycloak, fresh disposable SQL Server databases, a legacy user upgrade and [23 phone cases](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/PhoneNumberTests.cs). The phone suite uses its own fixture and restores time after expiry checks. All 13 production assemblies cleared the coverage gate. Auth.Passwordless reached 96.13%, Auth.AspNetCore 95.84% and Auth.SqlServer 97.41%. Package checks and the isolated consumer passed.

EF 10 reported no pending model changes. The upgrade script from ManagedScimConnections adds the nullable field and filtered tenant index. The demo API and production Next.js build passed. Desktop and mobile Chrome passed all 10 cases from auth, credentials, passwordless and phone specs against a disposable server. The local inbox and a test provider supplied codes. No carrier delivery was tested. Mintlify validation and broken-link checks passed on Node 22.

The unmodified upstream phone suite passed all 105 Vitest cases using a temporary config resolving workspace packages to their dev-source exports. See the [case review](phone-parity.md) for scope and differences.

## Phase 7 SCIM group permissions

On 20 December 2026, `sh tests/keycloak.sh --release` passed 262 tests with zero skips (89 unit, 153 integration, 6 plugin and 14 architecture). All 13 production assemblies cleared the coverage gate. Auth.Permissions reached 97.01%, Auth.Scim 98.60% and Auth.SqlServer 97.24%. Package checks and the isolated consumer passed. The demo API compiled with its existing custom provider. Mintlify validation and broken-link checks passed under Node 22.

[Group permission tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimPermissionTests.cs) exercised a protected HTTP endpoint and application-owned SQL grants on disposable SQL Server. They covered duplicate and overlapping sources, concurrent changes, rejection and exception rollback, tenant and external owner checks, retained manual grants, disabled connections and a 251-member group across replay pages. Live Keycloak covered SSO. No live vendor SCIM or demo browser tests ran. [Phase 7](../better-auth-dotnet/docs/modules.md#scim-group-permissions) uses the existing Phase 6 schema.

## Phase 6 managed SCIM connections

On 19 December 2026, `sh tests/keycloak.sh --release` passed 260 tests with zero skips (89 unit, 151 integration, 6 plugin and 14 architecture). All 13 production assemblies cleared the coverage gate. Auth.Scim reached 98.72% and Auth.SqlServer reached 97.23%. Package checks and the isolated consumer passed. The demo API compiled. Mintlify validation and broken-link checks passed under Node 22.

[Managed connection tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimConnectionTests.cs) used disposable SQL Server and exercised HTTP and native access, cross-tenant isolation, redacted metadata, simultaneous creation and rotation, expiry, write-time revocation and retry after a rejected reconciliation hook. OAuth used a controlled host verifier. Live Keycloak covered SSO. No live vendor SCIM or demo browser tests ran.

EF 10.0.16 reported no pending model changes. The reviewed SQL upgrade from DirectoryAttributes adds three tables with tenant-qualified keys and indexes. The suite exercised fresh databases and [upgrade of an existing directory](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/DirectoryLifecycleTests.cs). Apply [ManagedScimConnections](../better-auth-dotnet/docs/modules.md#managed-scim-connections) before deploying the updated session queries.

## Enterprise onboarding

On 19 December 2026, `sh tests/keycloak.sh --release` passed 255 tests with no skips (89 unit, 146 integration, 6 plugin and 14 architecture). All 13 assemblies cleared the line coverage threshold. Auth.Enterprise reached 97.16%. Package checks and the isolated consumer passed. Mintlify validation and broken-link checks passed under Node 22.

[Onboarding tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/EnterpriseOnboardingTests.cs) used disposable SQL Server, controlled OIDC responses and locally generated SAML certificates. They cover approved discovery, provider limits and updates, PKCE restart, shared callbacks, private_key_jwt, exact domain selection, expiry, transactional rollback on repeat login, XML import, signing and rollover. The live Keycloak tests cover existing OIDC and SAML flows.

## Phase 5 SCIM validation

On 19 December 2026 the completed `sh tests/keycloak.sh --release` rerun passed 251 tests with zero skips (89 unit, 142 integration, 6 plugin and 14 architecture). All 13 production assemblies exceeded the 90% coverage gate. Auth.Scim reached 99.03%. The live Keycloak SSO fixture, package checks and isolated consumer passed.

[SCIM validation tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimValidationTests.cs) used HTTP and native calls against disposable SQL Server. Rejected PATCH operations preserved versions, user activity and group membership. The original and expanded [paired HTTP probes](enterprise-parity.md#phase-5-validation-recheck) used local Better Auth 1.7.30 and SQL-backed .NET hosts. They matched on 30 of 35 and 52 of 59 HTTP statuses respectively. The temporary probe was excluded from normal test discovery. The demo API build, Mintlify validation, link checks and JSON example parsing passed. No live vendor SCIM or demo browser tests ran.

## Enterprise parity recheck

On 19 December 2026 the post-Phase 4 rerun of `sh tests/keycloak.sh --release` passed 250 tests with no skips, including 141 integration tests, live Keycloak, coverage gates, packaging and the isolated consumer. Local Better Auth 1.7.30 Vitest runs passed 22 SSO files (779 tests), 36 SCIM files (415 tests) and 14 organization files (373 passed, one TODO). Runs used dev-source resolution and disposable loopback PostgreSQL and MongoDB. Initial launcher and dependency resolution errors were resolved using the installed Vitest binary with source and native Node resolution.

[Paired SCIM results](enterprise-parity.md#matched-scim-http-results) came from temporary HTTP probes outside those counts. The expanded run included all 25 initial requests plus ten more. The regular integration project was rebuilt and checked for exclusion of the temporary probe. No upstream source or production configuration changed.

## Configurable enterprise profile verification

On 19 December 2026, `sh tests/keycloak.sh --release` passed 250 tests with zero skips (89 unit, 141 integration, 6 portable plugin and 14 architecture). All 13 production assemblies exceeded 90% line coverage. Auth.Enterprise reached 97.19%. Packaging and the isolated consumer passed.

[Live Keycloak](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/KeycloakInterop.cs) exercised the original JIT settings and admin-only first-login binding with OIDC Basic authentication, configured scopes, UserInfo, selected attributes and persistent SAML NameID. [Controlled providers](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/EnterpriseMappingTests.cs) exercised distinct SCIM identifiers, subject replacement denial, deleted assignments, mismatched UserInfo and signed attribute mappings against SQL Server. The demo API build and Mintlify validation and link checks passed. The run excluded demo browser tests and live third-party vendor tenants.

## Directory attributes verification

On 19 December 2026, `sh tests/keycloak.sh --release` passed 249 tests with zero skips (89 unit, 140 integration, 6 portable plugin and 14 architecture). Live Keycloak covered OIDC and SAML. All 13 production assemblies exceeded 90% line coverage, including Auth.Scim at 98.67% and Auth.SqlServer at 97.03%. Packaging, plugin checks and the isolated consumer passed.

[SCIM HTTP tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimAttributeTests.cs) used disposable SQL Server to check schema discovery, creation, filtered updates and removals, work-email searches, field selection, tenant isolation, invalid batch rollback and PUT. The 17 focused module tests passed again with added [native reconciliation checks](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/DirectoryLifecycleTests.cs) covering profile isolation between sources and host veto. EF reported no pending changes after DirectoryAttributes. The demo API build, Mintlify validation and link checks passed. No live vendor SCIM or demo browser run was performed.

## Directory lifecycle verification

On 19 December 2026, `sh tests/keycloak.sh --release` passed 248 tests with zero skips (89 unit, 6 portable plugin, 14 architecture and 139 integration). All 13 assemblies exceeded 90% line coverage. Auth.SqlServer reached 96.79% and Auth.Scim reached 98.87%. Packaging and the isolated consumer passed.

Live Keycloak covered OIDC and SAML. [Directory lifecycle](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/DirectoryLifecycleTests.cs) and [SCIM HTTP](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimTests.cs) exercised controlled providers and disposable SQL Server databases, including an upgrade from EnterpriseLifecycle, multiple sources, rollback, retention and concurrent reprovisioning. EF reported no pending model changes. Mintlify validation, link checks and the demo API build passed. This run excluded live vendor SCIM and demo browser tests.

## Preview 13 verification

On 13 December 2026, the Keycloak release run passed 242 .NET tests with no skips. The run included 89 unit, 6 portable plugin, 14 architecture and 133 SQL integration tests. All 13 production assemblies exceeded 90% line coverage. Auth.AspNetCore was lowest at 94.59%. Auth.ApiKeys reached 97.87%, Auth.Enterprise 96.71%, Auth.Scim 98.33% and Auth.SqlServer 96.80%. The package consumer restored and verified the local preview 13 artifacts. EF Core reported no pending model changes after EnterpriseLifecycle. The isolated demo passed 46 Playwright tests across desktop and mobile.

Run [tests/keycloak.sh --release](../better-auth-dotnet/tests/keycloak.sh) to include live sign-in. The [Keycloak fixture](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/KeycloakInterop.cs) used a real local Keycloak 26.4.7 server with two separate clients. It checked OIDC code exchange, signed SAML assertion validation, local account creation and replay rejection. The isolated test passed again after pinning the container digest and scoping TLS trust to the test client. The browser suite covers the demo separately.

[Lifecycle tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/EnterpriseLifecycleTests.cs) used an injected TXT resolver, a host organization policy and a tenant-bound SCIM client. [SAML lifecycle tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/SamlLifecycleTests.cs) used locally generated keys to test encrypted assertions, unsolicited login and both logout directions. External DNS propagation, production directories and other identity providers remain unverified. See [supported profiles](../better-auth-dotnet/docs/modules.md).

## Preview 12 verification

On 13 December 2026, the release script passed 89 unit, 6 portable plugin, 14 architecture and 128 SQL Server integration tests. All 13 assemblies passed the 90% line coverage gate. The lowest result was Auth.AspNetCore at 95.31%. The package consumer restored the local artifacts and passed the dependency and identity checks. EF Core reported no pending model changes after KeyRefill.

| Assembly | Line coverage | Evidence |
|---|---:|---|
| Auth.Passwordless | 96.77% | [Proof replay, wrong tenant, credential purposes and delivery failure](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ModuleTests.cs) |
| Auth.ApiKeys | 97.47% | [Grant checks, quota races, rate windows, refill and revocation](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ModuleTests.cs) |
| Auth.Enterprise | 98.36% | [Local signed assertion and simulated OIDC exchange](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/FederationTests.cs) |
| Auth.Scim | 97.93% | [HTTP directory lifecycle, membership, stale versions and federated access](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/ScimTests.cs) |

The isolated demo run passed 46 Playwright tests across desktop and mobile. The [new browser scenario](../auth-demo/web/tests/passwordless.spec.ts) exercises email OTP and the API key HTTP lifecycle from the browser. Preview 12 used local transport fixtures. See the preview 13 results for live coverage. Full upstream parity remains open in the [operation review](operation-parity.md#preview-13-modules).

## Source map

All paths below are relative to better-auth-main.

| Reference | Port and test focus |
|---|---|
| packages/core/src/db/get-tables.ts and packages/better-auth/src/db/internal-adapter.ts | Replace global email assumptions throughout lookup, writes, joins, token consumption, account linking and revocation |
| packages/better-auth/src/api/routes and src/auth/base.ts within that package | Preserve applicable endpoint contracts. Resolve tenant settings per request and test simultaneous hosts |
| packages/better-auth/src/plugins/access and admin | Translate string action rules to exact application action IDs. Delegate effective permissions to the host |
| packages/better-auth/src/integrations/next-js.ts and src/client within that package | Next.js SDK, SSR session reads, Server Actions, cookie propagation, refresh, sign-out and tab synchronization |
| packages/test-utils/src/adapter/suites and e2e/adapter/test/kysely-adapter | Reuse transaction, join, case normalization, compound uniqueness and MSSQL behavioral cases |
| e2e/integration/nextjs-demo | Existing SCIM browser example. Add first-party tenant and authentication journeys |
| packages/cli | Port schema, migration and script workflows to .NET tooling |

## Capability backlog

- Core and extensions include email credentials, recovery, verification, account linking, session management, rate limiting, secret rotation, access, admin, additional fields, custom sessions, multiple sessions, last login method, anonymous users, usernames and internationalization.
- Sign-in methods include email OTP, phone number, magic links, one-time tokens, two-factor, passkeys, CAPTCHA, compromised password checks, SIWE, social providers, generic OAuth, One Tap, OAuth popup and proxy flows.
- Protocols include bearer, JWT, device authorization, API keys, OAuth provider, CIMD, MCP, SSO including SAML and OIDC, SCIM and OpenAPI. Include test utilities for supported flows.
- Exclude Stripe, the organization plugin, non-Next.js clients, other database adapters and Redis storage. Review framework-specific suites for portable behaviors.

## Required new scenarios

| Area | Acceptance check |
|---|---|
| Platform | Provision a tenant through the web app, configure it and create its first user. Verify every privileged action including business access, impersonation and suspension against both authorized and ordinary identities. Verify audit attribution |
| Identity | Same normalized email works in two tenants. Simultaneous duplicate registrations within one tenant produce one account. Password changes, lockout, MFA, linking, deletion and revocation affect only that identity |
| Host and data | Reject missing, unknown and suspended tenant contexts. Exercise concurrent hosts, foreign keys, background jobs, bulk writes and recovery links across tenants |
| Policies | Tenant A requires Microsoft and MFA. Tenant B accepts password and Google. Verify UI, direct HTTP and callback enforcement. Test public, admin-created and invitation registration |
| Groups | With the sample grants, allow Service A edit, deny A delete, allow B delete and limit C to view. Granting only action 3 never grants 1 or 2. Missing service and unavailable provider deny access |
| Permission freshness | Remove group membership or edit a grant. Repeat the request immediately with the same cookie and then an existing JWT. Verify denial without re-login. Repeat for additions |
| External subtypes | Create supplier users and invited participants directly under the same tenant. Verify an invited participant works without a supplier and cannot access supplier records through shared group grants alone. Verify an unknown subtype receives no implicit supplier access. Test an application-defined subtype. |
| Suppliers | Two users in one supplier and one in another share a tenant and service grants. Verify list, detail, export, create, edit and delete boundaries. Repeat across tenants. Verify is_external never confers platform access |
| Browser | Playwright drives two subdomains in one browser, including SSR, session refresh, sign-out, invitation and recovery. Verify host-specific cookies and independent sessions |
| SQL lifecycle | Validate fresh install, application schema coexistence, generated SQL, upgrade from previous release and transaction rollback on failed provisioning |

## Tooling and gates

- xUnit v3, Shouldly, NSubstitute and FakeTimeProvider for unit tests. ArchUnitNET checks project dependencies.
- WebApplicationFactory, Testcontainers.MsSql and WireMock.Net for API, persistence and external provider contracts. Run against real SQL Server on x64 CI. Allow a dedicated test connection on ARM64 developer machines.
- Vitest for SDK tests and Playwright for Next.js browser tests. BenchmarkDotNet and k6 for performance baselines.
- Run CI on pull requests. Require at least 90% line coverage per production assembly with Coverlet and passing critical scenarios regardless of coverage. Require applicable unit, SQL, contract and browser tests before feature sign-off.
- Enable nullable annotations, warnings as errors, centralized dependency versions, cancellation-aware async APIs, public XML docs, OpenAPI and versioned migrations.

## Native services

Run the normal .NET suite with Docker. NativeClientTests checks scoped state and expiration. NativeHandlerTests checks handler signatures across the host and plugins. DirectServiceTests exercises SQL-backed native calls. The demo auth.spec.ts verifies that the HTTP session list agrees with the application session before and after sign-out.

For a local latency sample, run this from better-auth-dotnet with Docker available.

```sh
AUTH_MEASURE_READS=1 dotnet test tests/Auth.IntegrationTests -c Release --filter FullyQualifiedName~CancelledCallDoesNotSignOut --logger 'console;verbosity=detailed'
```

This measures 30 sequential session reads after warmup with SQL Server and security checks enabled. It is a diagnostic, with no timing assertion. This refactor adds no new upstream case mappings.

## Audit and social account management

See [authentication history](../better-auth-dotnet/docs/audit.md). DirectServiceTests checks scoped and global queries, platform authorization, exclusion of secrets, policy changes and issued sessions. SocialTests verifies unlink confirmation, session invalidation and removal. The isolated dashboard browser tests verify workspace filters, attribution and revocation from account history. The upstream account suite remains partially mapped.

### Account management preview 7

The December 13, 2026 run passed 85 unit, 106 SQL Server integration and 8 architecture tests. Combined line coverage ranged from 96.40% to 100% across the nine production assemblies. The isolated Chrome run passed 40 cases across desktop and mobile. All nine preview 7 packages built and the package consumer ran.

- AccountContractTests checks typed JSON omission, explicit removal, invalid fields and default deletion policy.
- AccountManagementTests checks subject mismatches, mailbox proof, remaining login methods, profile isolation, replacement codes, concurrent deletion, replay and JWT invalidation.
- ProviderTokenTests checks rotation, near-expiry refresh and signed identity changes. DirectServiceTests checks profile and deletion history without secrets.
- The profile and social browser specs exercise profile editing, confirmed deletion, linking, profile lookup and unlinking. These use a local inbox and simulated provider responses. Production email delivery and live Google and Entra consent remain unverified.

See the [operation register](operation-parity.md#account-policy-decisions) for differences from the TypeScript reference.

### Administration preview 8

The December 13, 2026 run passed 85 unit, 110 SQL Server integration and 8 architecture tests. Combined line coverage ranged from 96.32% to 100% across all nine production assemblies. The nine preview packages built and the sample consumer ran. The full isolated Chrome suite passed 42 cases on desktop and mobile with two workers. A previous concurrent run had four browser timeouts while SQL tests were running. The rerun used the original assertions and timeouts.

DirectoryTests exercises tenant isolation, filtering and edits, password replacement, timed suspension, individual revocation, deletion, delegated identity, expiry and stop. DirectServiceTests verifies original actor attribution and loss of delegated access after revocation and platform sign-out. The management browser flow verifies permitted reports and denied billing under the same delegated identity. See [user administration](../better-auth-dotnet/docs/tenant-administration.md#user-administration) for host responsibilities.

### Two-factor preview 9

On December 13, 2026, 89 unit, 116 SQL Server integration and 8 architecture tests passed. Auth.TwoFactor reached 97.46% line coverage. All nine production assemblies reached 96.27% or higher. Nine preview packages built and the sample consumer passed. All 44 desktop and mobile browser cases passed in an isolated demo with simulated social providers and a test mailbox. The local demo applied FactorManagement and returned 401 for anonymous access to factor settings.

ManagementTests exercises replacement, stale sessions, email expiry, independent challenge limits and recovery without session issuance. SocialFactorManagementRequiresOptInAndRecentLogin verifies the social-only opt-in and ten-minute cutoff. See [MFA decisions](mfa-standards.md) and [remaining upstream case mapping](upstream-tests.csv). Physical authenticator apps and live email delivery were outside this run.

### Architecture and transaction review, preview 10

On December 13, 2026, the local Release run passed 89 unit, 121 SQL Server integration and 8 architecture tests. Combined coverage ranged from 96.48% to 100% across nine production assemblies. Auth.TwoFactor reached 97.44%. Nine packages built and the NuGet consumer passed. A separate Chrome run passed 44 desktop and mobile cases against the social test database with simulated providers.

Run `sh tests/verify.sh` from better-auth-dotnet. CI uses this same script. Each run writes to a fresh directory under artifacts, checks the number of reports against the test projects, discovers production projects under src and enforces 90% line coverage per assembly. An empty results directory failed the check as expected. The browser suite remains a separate check.

| Area | Evidence | Remaining work |
| --- | --- | --- |
| Responsibilities | OperationAuthorizer resolves origin, audience, session and tenant. OperationRunner coordinates scope, execution, publication and audit. | Review social provider exchange and grant persistence together before changing refresh serialization. |
| Plugin independence | SecurityDependsOnlyOnCoreContracts checks the compiled dependency graph. The security package no longer has friend access to either the host or SQL assembly. | Resolved in preview 11 for both Social and MFA. |
| Transactions | FailedCommitPublishesNothingAndRestoresProof rejects the real SQL commit for TOTP and recovery. It checks response state before commit, HTTP failure, successful retry and replay rejection. NativeClientTests covers delayed native publication. | An uncertain commit outcome needs reconciliation. Audit inserts and external delivery are separate from the authentication transaction. |
| Behaviour | [MFA evidence and exceptions](mfa-standards.md#behavioural-evidence) | [Operation gaps](operation-parity.md) and upstream suites still marked partial remain open. |
| Deployment | Release tests and package smoke test passed locally. | Verify production key encryption and rotation, live provider credentials, real email delivery, failover and load in the deployment environment. The local demo reported an unencrypted development key ring. |

### Plugin independence, preview 11

On December 13, 2026, the local Release gate passed 89 unit, 4 portable plugin, 10 architecture and 121 SQL Server integration cases. All nine production assemblies exceeded 90% line coverage. Coverage ranged from 96.37% to 100%, with Auth.TwoFactor at 98.40% and Auth.Social at 97.59%. The isolated desktop and mobile Chrome run passed 44 cases using simulated providers and the local email inbox.

[Portable plugin tests](../better-auth-dotnet/tests/Auth.PluginTests) run under Microsoft.NETCore.App with no web host or database. They exercise TOTP generation, policy changes, challenge issuance, provider discovery and PKCE state binding. [Architecture tests](../better-auth-dotnet/tests/Auth.ArchitectureTests/DependencyTests.cs) check compiled dependencies and friend access. SQL integration tests cover the reference stores, including concurrent verification, rollback, social linking, grant rotation and tenant isolation. No additional persistence provider was certified.

All nine packages built. An early consumer restore selected an older cached package with the same preview version. The release script now isolates the consumer cache, restricts Auth.* to the current build and [verifies hashes and plugin manifests](../better-auth-dotnet/tests/check_plugins.py). The complete script passed on a fresh run. See [host implementation requirements](../better-auth-dotnet/docs/using-services.md#portable-plugins).

## Username port — 2026-12-20 UTC

Debug suites passed with 100 unit, 15 architecture and 6 plugin tests. The filtered SQL run passed 113 tests across username, reCAPTCHA, social, MFA, credentials, administration, native services and sessions. Follow-up runs passed all 14 UsernameTests with expanded admin assertions and 16 overlapping username and shared callback cases after the test provider change. EF reported no pending model changes. Fresh disposable SQL fixtures and existing local demo databases migrated successfully.

The Next.js production build passed. Desktop and mobile Playwright ran username, auth, profile, credentials, sessions and two-factor flows. Eleven passed initially and seven passed on sequential retry after the demo returned request limit responses. Eight more admin and simulated Google and Microsoft cases passed against the isolated test API. Mintlify validation and broken link checks passed. No live provider tests, upstream TypeScript run or full release coverage gate were performed.

## Session bearer transport — 2026-12-20 UTC

The solution built successfully. Debug suites passed with 103 unit, 15 architecture, 6 plugin and 106 selected SQL integration tests. The SQL filter covered session bearer, sessions, direct services, usernames, two-factor, credentials and social login. The production demo web build passed. With a disposable key and signature enforcement enabled, 8 desktop and mobile Playwright cases passed across bearer, auth, username and device sessions. Mintlify validation and broken-link checks passed. No schema change, live provider test, upstream TypeScript run or full release coverage run was involved.

## Multi-session — 2026-12-20 UTC

Passed 26 SQL Server integration tests filtered to SessionTests and SessionBearerTests (including eight MultiSessionTests), 103 unit tests, 15 architecture tests and six plugin tests. The Next.js production build and eight Chrome desktop and mobile checks across auth.spec.ts, username.spec.ts and sessions.spec.ts passed against a disposable Studio SQL container. Mintlify validation and broken-link checks passed with Node 22. This focused run excluded the full integration suite, live providers, upstream TypeScript tests and package release checks.

## Asymmetric JWT plugin — 2026-12-21 UTC

The Release run through `sh tests/keycloak.sh --release` produced all four suite coverage reports and the package and consumer artifacts. The original terminal log was unavailable after resuming. Rechecking coverage showed 98.64% for Auth.Jwt and at least 90% for all 14 assemblies. The package identity check and isolated consumer ran successfully again. EF reported no pending model changes.

After adding the concurrent revocation case, 34 Release SQL integration tests passed with zero skips. The filter covered JwtPluginTests, SessionTests, SessionBearerTests and DirectoryMigrationBackfillsExistingAccounts. Fresh and upgraded disposable databases were exercised. Studio's Next.js build and eight desktop and mobile JWT, account and session checks passed. Node verified ES256 using the public JWKS. Mintlify validation and link checks passed. Other algorithms were exercised within .NET. A live remote signer and upstream TypeScript suites were not run.

## Generic OAuth — 2026-12-21 UTC

The Release run through `sh tests/keycloak.sh --release` passed 360 tests with zero skips (233 integration, 106 unit, 15 architecture and six plugin). Auth.Social reached 96.71% line coverage. All 14 assemblies cleared 90%. Packaging, plugin dependency checks and the isolated consumer passed. EF reported no pending model changes. The SQL tests exercised fresh and upgraded disposable databases.

Studio's Next.js production build passed. With social and bearer tests enabled, all 62 Playwright tests passed against the disposable demo. Mintlify validation and broken-link checks passed.

GenericKeycloakInterop exercised a live disposable Keycloak realm. The other nine presets used fixtures. Live provider logout and the upstream TypeScript suite were not exercised. See [Generic OAuth parity](operation-parity.md#generic-oauth) for the scope of the port.

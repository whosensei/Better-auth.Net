# Working on Auth .NET

This is an embeddable .NET 10 authentication library in preview. Run commands below from this directory. Start with the [README](README.md) for protocols, [host walkthrough](docs/host-integration.md) for installation and [service guide](docs/using-services.md) for in-process use.

## Integrating a consuming application

Use the [plain Markdown plugin index](docs/agents/README.md) to select a module and read its registration steps and verification checks.

Start with [INTEGRATION.md](INTEGRATION.md). Read the consumer's own instructions before editing. Use [llms.txt](llms.txt) to find a topic or [llms-full.txt](llms-full.txt) for a single offline reference. Keep consumer changes in the host. Preserve existing authentication defaults, tenant boundaries and business migrations. Verify a denied request, successful login, tenant isolation and sign-out with disposable fixtures. Report any untested steps and required settings without values.

Edit [the Mintlify walkthrough](mintlify/integration.mdx) and the relevant topic pages first. Run `python3 docs/export-guides.py` from the library root after editing pages or navigation. Run `python3 docs/export-guides.py --check` to detect stale copies. Keep the Markdown guides and root exports in sync.

## What exists and where it belongs

| Component under src | Responsibility and dependency rules |
| --- | --- |
| Auth.Abstractions | Public requests, services, results and plugin contracts. Keep independent of other Auth assemblies and Microsoft frameworks. |
| Auth.Core | Domain rules and shared primitives. No other Auth assembly, HTTP or EF dependency. |
| Auth.SqlServer | AuthDb, tenant binding, stores, constraints and EF migrations in the auth schema. Keep application tables in the host. |
| Auth.AspNetCore | DI, request adapters, native operations, session authentication, email credentials, recovery, account management, invitations, platform and tenant administration, impersonation and audit. |
| Auth.Permissions, Auth.Jwt | Optional service/action authorization and application tokens. Neither references the host or SQL adapter. The host selects these plugins. |
| Auth.Security | Optional throttling, lockouts and password screening. Its only Auth dependency is Core. |
| Auth.TwoFactor, Auth.Social, Auth.Passwordless, Auth.ApiKeys, Auth.Enterprise, Auth.Scim | Portable MFA, Google/Microsoft login, email OTP and magic links, personal keys, OIDC/SAML federation and directory provisioning. Reference only Core and Abstractions among Auth assemblies. No ASP.NET Core, EF, SqlClient or access to adapter internals. |

The [architecture tests](tests/Auth.ArchitectureTests) enforce these boundaries. Keep optional plugins independent. The consuming application chooses registrations. For example, social login must still deny access when policy requires MFA and the MFA plugin is missing.

Preview 13 includes [provisioning hooks](docs/provisioning.md) for resolution, validation and transactional host writes. Later directory updates do not repeat account creation hooks. SCIM group membership does not assign application permissions. See [module limits](docs/modules.md) before promising provider support. The [server](samples/Auth.Server/Program.cs) and [package consumer](samples/Auth.Consumer/Program.cs) demonstrate different subsets of the library.

## Follow the operation from entry to commit

1. Trace the public service and its HTTP mapping. The web adapter translates requests, cookies and results. Keep HTTP types out of operation handlers. Both entry points should exercise the same rules.
2. Each operation gets a fresh DI scope and AuthDb. Bind the validated host, read current tenant policy and validate the caller. Pass cancellation through service, store and external calls.
3. Run the handler and store changes. Publish queued session and device cookie changes only on success. Never issue a session on rollback or an unfinished challenge. Audit writes and security counter reservations have independent lifetimes.
4. An application's ambient DbContext transaction does not cover a separate service call. Enlist provisioning writes in the supplied transaction. Never commit or dispose it from the hook. Use an outbox for external effects. See [transaction semantics](docs/using-services.md#execution-and-transactions).

## Invariants to preserve

- Derive tenant identity from validated host information. Reject unknown and inactive tenants. Keep the reserved admin host, platform identities and platform sessions separate. Preserve HTTPS, origin checks and host-only cookies.
- Scope reads, writes, bulk SQL, unique keys, proofs, caches and counters to the correct tenant or explicit platform scope. Test identical email addresses across tenants. Never use a client-supplied tenant ID as authority.
- Recheck current session, revocation and policy. Keep application JWTs separate from provider grants. Bind one-time proofs to the correct purpose, identity and flow. Preserve expiry, replay protection and atomic consumption.
- Check exact service and action grants plus resource ownership on the server. Missing scope or unavailable grants deny access. User type and UI visibility grant nothing. Preserve explicit impersonation opt-in and [audit attribution](docs/audit.md) for actor and effective user.
- Keep secrets out of responses, exceptions, logs and fixtures. Preserve existing hashing and Data Protection boundaries. Do not disable checks to make a test pass.

## Making a change

1. Find the nearest handler, contract, store, route and tests. Reproduce a bug with a regression test or specify the new success and denial cases. Keep changes focused.
2. Match neighboring C# files. Use file-scoped namespaces, four spaces, PascalCase types and methods, camelCase locals, narrow visibility and XML summaries on public APIs. Keep nullable analysis and warnings-as-errors on. Use the injected TimeProvider for time-sensitive rules.
3. Public operation services return `Task<AuthResult<T>>` with a final `CancellationToken`. Preserve typed failures and map them at the web boundary. Follow [public contract tests](tests/Auth.ArchitectureTests/PublicContractTests.cs) for scope and exceptions.
4. Keep shared dependency versions in [Directory.Packages.props](Directory.Packages.props). Add new projects to [Auth.slnx](Auth.slnx). For a package version change align [source version](src/Directory.Build.props), [consumer references](samples/Auth.Consumer/Auth.Consumer.csproj) and examples.
5. Preserve applied migration history. Add a forward migration and update the model snapshot for schema changes. Review generated SQL, tenant constraints, defaults and existing-row upgrades. With the [sample settings](docs/host-integration.md) and dotnet-ef 10, check the model using the commands below. Test fresh and upgraded disposable databases.
6. During preview update changed contracts, all callers, tests, README, relevant docs and Mintlify pages together. Remove superseded APIs unless compatibility is explicitly required. Check the sibling demo when available. The package README comes from [using-services.md](docs/using-services.md).

```sh
dotnet ef migrations add ChangeName --project src/Auth.SqlServer --startup-project samples/Auth.Server
dotnet ef migrations has-pending-model-changes --project src/Auth.SqlServer --startup-project samples/Auth.Server
```

## Verify the affected paths

Use xUnit and Shouldly as in neighboring tests. Include negative cases for wrong tenants, stale credentials, replay, denied permissions or rollback when relevant. Use SQL integration tests for persistence and race behavior.

```sh
dotnet restore Auth.slnx
dotnet test tests/Auth.UnitTests
dotnet test tests/Auth.ArchitectureTests
dotnet test tests/Auth.PluginTests
# Docker provides disposable SQL Server
dotnet test tests/Auth.IntegrationTests
# Full CI run including live Keycloak
sh tests/keycloak.sh --release
```

The [release script](tests/verify.sh) runs the Release suite, requires at least 90% line coverage **per production assembly**, packs the libraries, checks plugin dependencies and runs the isolated package consumer. The Keycloak wrapper supplies the live realm. Plain dotnet test skips those cases without the fixture. Use Docker, Python 3, curl and OpenSSL with -addext support. For Mintlify edits run `npx mint validate` and `npx mint broken-links` from mintlify with Node.js 22.

Report the actual checks and gaps. Keep bin, obj, artifacts, TestResults and secrets out of changes. Never run migration or bootstrap examples against a shared database as a test.

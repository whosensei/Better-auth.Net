# Better Auth port workspace

Start with [the .NET agent guide](better-auth-dotnet/AGENTS.md) for library changes and [the host walkthrough](better-auth-dotnet/docs/host-integration.md) for application integration.

| Directory | How to use it |
| --- | --- |
| [better-auth-dotnet](better-auth-dotnet/README.md) | The product. Run library commands here. Keep reusable behavior, SQL migrations, samples, package definitions and .NET tests together. |
| [auth-demo](auth-demo/README.md) | A separate ASP.NET Core and Next.js consumer. Check it when routes, cookies, claims or public services change. Keep the test inbox, local certificates, seed data and demo policies out of the library. |
| [better-auth-main](better-auth-main/AGENTS.md) | Upstream TypeScript reference for behavior comparisons. Leave it unchanged for port work. Follow its own instructions for explicitly requested upstream work. |
| [docs](docs/port-design.md) | Design intent, parity decisions and dated verification evidence. Check current source and tests before treating a proposal as implemented. |

## Working across directories

1. Identify the affected component and read its local instructions. Check for existing edits in each relevant checkout. This workspace may be unpacked without Git metadata. Preserve unrelated changes.
2. For a port, find the upstream behavior and tests, then check the [operation review](docs/operation-parity.md), [enterprise review](docs/enterprise-parity.md) and [MFA review](docs/mfa-standards.md) as applicable. Record intentional differences and corresponding .NET tests. Preserve tenant isolation even where upstream behavior differs.
3. Change the library and affected consumers together. For demo changes follow the [demo setup](auth-demo/README.md), run the web build and exercise the affected Playwright flows with the API and web server running.
4. Keep secrets, local databases and generated output out of patches. Never print .env values, private keys, cookies, tokens or live connection strings. Use disposable fixtures for tests.
5. Report changed behavior, checks run, skipped checks and any migration or host configuration needed. Update [verification evidence](docs/verification.md) only for runs actually performed. The [upstream inventory](docs/upstream-tests.csv) tracks sources, not a parity percentage.

# Auth .NET

A workspace has its own hostname, users, policies and sessions. With the parent domain `example.test`, Alice signs in at `one.example.test`. An operator provisions her account at `admin.example.test`. Each host keeps its own cookie.

- [Integrate an existing API](integration.md) — Keep your routes, select a scheme and test a tenant login from the browser.
- [Run the sample server](setup.md) — Prepare SQL Server, create the first tenant and try the sample account endpoint.

## Choose a starting point

| Goal | Guide | Check your result |
|---|---|---|
| Try the browser flows | [Run Studio](studio.md) | Create an account and inspect its devices |
| Add auth to an API | [Integrate an existing API](integration.md) | Serve a protected account endpoint |
| Build a login screen | [Call the HTTP API](client.md) | Read the session and sign out |
| Skip the HTTP layer | [Inject C# services](services.md) | Bind one tenant and client per scope |
| Manage workspaces | [Administer tenants](administration.md) | Invite a user and inspect [history](audit.md) |

## Choose a sign-in method

Start with [email and password](credentials.md). Add [two-step verification](mfa.md) for a second challenge, [email codes and magic links](passwordless.md) for passwordless access, [Google or Microsoft](social.md) for social login, or [enterprise federation](enterprise.md) for an organization identity provider.

Use [sessions](sessions.md) for browsers, [JWT exchange](jwt.md) for application tokens and [API keys](keys.md) for scoped programmatic access. [Permissions](permissions.md) decide which resources a signed-in caller can use.

## Preview scope

These guides describe the local C# port. Optional routes depend on the services registered by your host. Check the [route index](routes.md), [configuration reference](settings.md) and [deployment checks](operations.md) before enabling a feature. The sample server and Studio enable different sets of plugins.

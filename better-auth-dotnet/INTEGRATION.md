# Add auth to an existing API

Start with one protected route, `GET /api/me`. A user signs in on the tenant website, the browser stores a session cookie, and your API reads the authenticated user and tenant. Your other routes keep their existing policies.

```text
Browser on one.example.test
  → POST /api/auth/sign-in/email
  → Your ASP.NET Core app runs Auth .NET
  → SQL Server checks the account and stores the session
  ← The browser receives a secure HttpOnly cookie

Browser sends the cookie with GET /api/me
  → The Auth scheme validates the session in SQL Server
  → ASP.NET Core checks the endpoint policy
  ← Your handler returns the user and tenant IDs
```

The library runs inside your application. You can use ordinary browser fetch calls without a Better Auth JavaScript package or separate authentication server. Redis, permissions and MFA are optional. For a backend that owns its login controllers too, see [inject C# services](docs/agents/services.md).

## 1. Check the existing application

| Inspect | Decide before you edit |
| --- | --- |
| Web project and storage | This preview targets .NET 10 and SQL Server. Keep your business DbContext and migrations. Auth uses its own AuthDb and the `auth` schema. |
| Authentication | Find the default scheme, fallback policy and any scheme named `Auth`. Keep existing defaults. Resolve a name collision before registering the fixed `Auth` scheme. |
| Routes | Reserve `/api/auth` and choose a free account route. If a fallback policy requires login, ensure anonymous users can reach the intended login and discovery routes. Test this without weakening unrelated routes. |
| Accounts | Existing user rows and password hashes do not become Auth accounts automatically. Plan provisioning and link your records by the verified tenant and user IDs. Keep the old sign-in path available during migration. |
| Network | Use HTTPS on a tenant hostname even for one tenant. For a separate frontend, serve the API under the same browser origin through a trusted proxy. |

For the examples, use a disposable SQL Server database, a trusted certificate covering `one.example.test` and `admin.example.test`, and local DNS mapping both names to loopback. Replace the example names together. Set the parent domain to `example.test`, without a scheme, port or tenant slug.

## 2. Reference the library

Run these shell examples from the `better-auth-dotnet` checkout. Set the absolute path once. Choose one reference method.

```sh
host=/absolute/path/to/MyApi/MyApi.csproj
dotnet add "$host" reference src/Auth.AspNetCore/Auth.AspNetCore.csproj
```

For a NuGet consumer, use the following commands instead. Build a local feed from this checkout. Keep all Auth packages on the same version and retain the host's sources for other dependencies.

```sh
host=/absolute/path/to/MyApi/MyApi.csproj
dotnet pack Auth.slnx -c Release -m:1 -o artifacts/packages
dotnet nuget add source "$PWD/artifacts/packages" --name AuthLocal \
  --configfile /absolute/path/to/MyApi/NuGet.Config
dotnet add "$host" package Auth.AspNetCore --version 0.1.0-preview.13
```

Use an existing host NuGet.Config or create one beside the project with `<configuration><packageSources /></configuration>` first. If you use package source mapping, assign `Auth.*` to `AuthLocal`. With central package management put the version in the host's Directory.Packages.props. A local feed path must also be available to the build agent or replaced with your internal feed.

## 3. Merge the host registration

This complete example keeps any existing default scheme by selecting `Auth` explicitly on the new endpoint. Merge the lines into your existing Program.cs. Keep one builder, one middleware pipeline and one call to Run. Preserve existing controller mappings and middleware.

```csharp
using System.Security.Claims;
using Auth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
var connection = builder.Configuration.GetConnectionString("Auth")
    ?? throw new InvalidOperationException("Set ConnectionStrings__Auth.");
var domain = builder.Configuration["Auth:Domain"]
    ?? throw new InvalidOperationException("Set Auth__Domain.");

builder.Services.AddAuth(connection, domain);
builder.Services.AddAuthentication().AddAuthSession();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapAuth();

app.MapGet("/api/me", (ClaimsPrincipal user) => Results.Ok(new
{
    userId = user.FindFirstValue(ClaimTypes.NameIdentifier),
    tenantId = user.FindFirstValue("tenant_id"),
    name = user.Identity?.Name
})).RequireAuthorization(policy => policy
    .AddAuthenticationSchemes("Auth")
    .RequireAuthenticatedUser());

app.Run();
```

If Auth should be your default, replace the authentication registration with `builder.Services.AddAuthentication("Auth").AddAuthSession();`. Then `.RequireAuthorization()` uses the default policy. Review existing policies before changing the default.

For MVC, keep your existing `AddControllers()` and `MapControllers()`. To try the same account route as a controller, omit the minimal `MapGet` above and add this file.

```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/me")]
[Authorize(AuthenticationSchemes = "Auth")]
public sealed class AccountController : ControllerBase
{
    [HttpGet]
    public IActionResult Get() => Ok(new
    {
        userId = User.FindFirstValue(ClaimTypes.NameIdentifier),
        tenantId = User.FindFirstValue("tenant_id"),
        name = User.Identity?.Name
    });
}
```

Use the authenticated tenant ID in every business data query. Check the caller's rights to the requested record as well. A tenant ID from the request body cannot establish membership.

## 4. Prepare the database and tenant

Set the same configuration for the sample and your API. Supply `AUTH_SQL_CONNECTION` privately. Install dotnet-ef 10 for the migration command. Run it only against the disposable development database.

```sh
export Auth__Domain=example.test
export ConnectionStrings__Auth="${AUTH_SQL_CONNECTION:?Set the development database secret}"
dotnet ef database update --project src/Auth.SqlServer --startup-project samples/Auth.Server
```

For this build apply migrations through `SessionProfileVersion` even without Redis. Auth tracks them in `auth.__EFMigrationsHistory`. Before upgrading an existing database, back it up and review the migration SQL on a copy. Keep schema deployment separate from normal application startup.

**Already have an active tenant and test account?** Use their hostname and skip to step 5. Otherwise, use the sample for setup only. For a fresh installation provide `Bootstrap__Email` and `Bootstrap__Password` privately for one run. Use a 15–128 character password. Skip the bootstrap command if an administrator already exists.

```sh
dotnet run --project samples/Auth.Server -- bootstrap-admin
unset Bootstrap__Email Bootstrap__Password
dotnet run --project samples/Auth.Server -- --urls https://localhost:7043
```

Use an HTTP client with a private cookie jar. Send JSON POST requests in order to `https://admin.example.test:7043/api/platform`. Replace placeholders locally. Keep credentials and cookies out of logs and commits.

| Append to the platform URL | JSON body |
| --- | --- |
| `/sign-in/email` | `{"email":"<admin email>","password":"<admin password>"}` |
| `/tenants` | `{"slug":"one"}` |
| `/tenants/one/users` | `{"name":"Sam","email":"sam@example.test","password":"<new user password>"}` |
| `/sign-out` | `{}` |

The new workspace defaults to admin-only registration. Provisioning Sam creates an account without signing Sam in. The sample owns the bootstrap command and platform routes. Your application only needs `MapAuth()` for the tenant flow. See [tenant administration](docs/agents/administration.md) for invitations and public registration.

## 5. Connect the browser

Stop the sample before reusing port 7043. Start your own API with the same settings and certificate.

```sh
dotnet build "$host"
dotnet run --project "$host" --no-launch-profile -- --urls https://localhost:7043
```

Serve the login page on the tenant origin. Call this function from your form with Sam's credentials. This first pass assumes password login without additional challenges.

```js
async function signIn(email, password) {
  const login = await fetch('/api/auth/sign-in/email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password })
  });
  if (!login.ok) throw new Error('Sign-in failed (' + login.status + ')');
  const result = await login.json();
  if (result.twoFactorRequired || result.verificationRequired) {
    return { step: 'continue', result };
  }
  const me = await fetch('/api/me', { cache: 'no-store' });
  if (!me.ok) throw new Error('Account unavailable (' + me.status + ')');
  return { step: 'signed-in', account: await me.json() };
}
```

The browser sends the HttpOnly cookie automatically on same-origin requests. Keep credentials out of local storage. Follow [the client guide](docs/agents/client.md) for discovery, challenges and sign-out. If you proxy requests, preserve the validated tenant hostname, HTTPS scheme, port and separate Set-Cookie headers. Reject unknown hosts. See [Studio](docs/agents/studio.md) for a Next.js example.

## 6. Verify the integration

Use a fresh browser session at `https://one.example.test:7043`. In an API client, keep the same tenant cookie jar for the sequence. POST JSON with the application/json content type.

| Request | Expected result |
| --- | --- |
| GET `/api/auth/options` | The active workspace is one. |
| GET `/api/me` | 401 before sign-in. |
| POST `/api/auth/sign-in/email` with Sam's email and password | The completed login sets a secure, host-only session cookie. |
| GET `/api/auth/get-session` | Public account and session metadata. |
| GET `/api/me` | 200 with Sam's user and tenant IDs. |
| POST `/api/auth/sign-out` with `{}`, then GET `/api/me` | The session is revoked. The protected request returns 401. |

Repeat with another active tenant. The first tenant's session must never return its data there. Exercise existing sign-in and protected routes with their original scheme too.

| Symptom | First check |
| --- | --- |
| Options returns 404 | Check the tenant slug, active flag, database and actual request Host. |
| Sign-in returns 403 | Verify HTTPS and an exact Origin match including the port. Check account verification policy. |
| Login succeeds but the account returns 401 | Check cookie forwarding, hostname, pending MFA and the endpoint's authentication scheme. |
| Login redirects to your old login page | Inspect the existing fallback policy and challenge scheme. |
| SQL reports missing columns | Compare the host package version and applied Auth migrations. |

## 7. Decide what to enable next

- **Existing authorization system** — Keep your own policies. Skip Auth.Permissions entirely.
- **Service actions** — Add [permissions](docs/agents/permissions.md) and explicitly protect selected endpoints. HTTP verbs do not automatically grant actions. An internal C# method call does not rerun endpoint authorization.
- **Security controls** — Review [rate limits and lockouts](docs/agents/security.md) before launch. The minimal example omits Auth.Security. The sample enables it.
- **Session performance** — Budget for SQL validation on each normal authenticated request. The optional [session profile cache](docs/agents/sessions.md) still checks the live session.
- **Deployment** — Follow [deployment checks](docs/agents/operations.md), test revocation and review persistent keys, recovery delivery and proxy settings before rollout.

## Handoff to a coding agent

Copy this task into the consuming repository and provide the path to the matching library checkout.

> Read INTEGRATION.md in the Auth .NET checkout and inspect this application's local instructions, routes, scheme registrations, user model and database deployment process. Add tenant cookie login to one protected endpoint, preserving existing sign-in and authorization. Use the application's configuration and secret mechanisms. Leave optional plugins disabled unless requested. Use disposable fixtures for verification. Report changed files, required settings by name, migration target, test outcomes and anything you could not verify. Never expose credentials or run setup against a shared database.

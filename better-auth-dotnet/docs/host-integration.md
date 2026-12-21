# Embed Auth in another ASP.NET Core host

Use [Guest Access](modules.md#guest-access) to opt selected lookups and form submissions into temporary visitor access.

For [phone authentication](modules.md#phone-authentication), register `AddPhoneNumber` from Auth.Passwordless with an SMS sender. Use `IPhoneNumberService` for OTP verification, phone and password sign-in, recovery and number changes.

Configure [SCIM group permissions](modules.md#scim-group-permissions) to map trusted groups to service actions and reconcile host grants in the same SQL transaction. See [managed SCIM connections](modules.md#managed-scim-connections) for the SQL upgrade, administrator policy, scoped grants, credential rotation and retirement.

See [enterprise onboarding](modules.md#enterprise-onboarding) for IEnterpriseService sign-in selection and callbacks, OIDC discovery, SAML metadata, IProviderManagement updates and transactional provisioning.

This walkthrough uses a .NET 10 web app, SQL Server, tenant cookie sessions and the optional Auth.Security plugin. The [sample server](../samples/Auth.Server/Program.cs) handles first-time administration. Your app serves tenant routes and a protected `GET /account`. Both use the same development database and parent domain.

For a backend that owns its own controllers or runs without HTTP routes, see [in-process services](using-services.md) and the [console consumer](../samples/Auth.Consumer/Program.cs).

## 1. Reference the library

Choose one approach. Run the following from `better-auth-dotnet` with the .NET 10 SDK. Replace the example path with your web project.

**Developing against source** — use project references when the library checkout is available on every build machine.

```sh
host=/absolute/path/to/MyApi/MyApi.csproj
dotnet add "$host" reference src/Auth.AspNetCore/Auth.AspNetCore.csproj src/Auth.Security/Auth.Security.csproj
```

**Using NuGet packages** — build a local feed. The preview version is defined in [src/Directory.Build.props](../src/Directory.Build.props). Keep all Auth packages on the same build.

```sh
dotnet pack Auth.slnx -c Release -m:1 -o artifacts/packages
```

In the host directory add the absolute path to that packages folder as a source in the host's NuGet.Config. Keep your existing dependency sources. Map `Auth.*` to the local feed when using multiple sources. See the [isolated restore configuration](../tests/consumer.nuget.config) for a mapping example. Add these references inside the host project, then run `dotnet restore`. For central package management move versions to the host's Directory.Packages.props.

```xml
<ItemGroup>
  <PackageReference Include="Auth.AspNetCore" Version="0.1.0-preview.13" />
  <PackageReference Include="Auth.Security" Version="0.1.0-preview.13" />
</ItemGroup>
```

Auth.AspNetCore brings in the SQL adapter, Core and Abstractions. For an isolated check after rebuilding the same preview version, restore with `--packages` pointing to a fresh directory to avoid reusing cached Auth binaries.

## 2. Wire up Program.cs

This complete example assumes Auth is the default authentication scheme. In an existing app merge the registrations into its builder and reuse the existing middleware pipeline.

```csharp
using Auth.AspNetCore;
using Auth.Security;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuth(
    builder.Configuration.GetConnectionString("Auth")
        ?? throw new InvalidOperationException("Set ConnectionStrings__Auth."),
    builder.Configuration["Auth:Domain"]
        ?? throw new InvalidOperationException("Set Auth__Domain."));
builder.Services.AddAuthSecurity();
builder.Services.AddAuthentication("Auth").AddAuthSession();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapAuth();
app.MapGet("/account", (HttpContext http) => Results.Ok(new
{
    name = http.User.Identity!.Name,
    tenantId = http.User.FindFirst("tenant_id")!.Value
})).RequireAuthorization();
app.Run();
```

If another scheme is already the default, use `builder.Services.AddAuthentication().AddAuthSession();` and explicitly select the registered scheme on tenant endpoints with `.RequireAuthorization(policy => policy.AddAuthenticationSchemes("Auth").RequireAuthenticatedUser())`. Check for an existing scheme named Auth first.

`MapAuth()` exposes tenant operations under `/api/auth`. Add `app.MapAuthPlatform();` before Run only if this app should also expose the administration API. The offline bootstrap command belongs to the sample. Mapping routes alone does not add that command to your application.

## 3. Prepare a dedicated development database

Install dotnet-ef 10. Configure local DNS for `admin.example.test` and `one.example.test` to resolve to loopback. Configure Kestrel with a trusted HTTPS certificate covering both names. The parent domain setting contains no scheme, subdomain or port.

Supply the connection string through a secret store or environment variable. Set these values for both the sample and your app. Run migration commands from the library checkout matching the host's package version.

```sh
export Auth__Domain=example.test
export ConnectionStrings__Auth="${AUTH_SQL_CONNECTION:?Set a development SQL connection string}"
dotnet ef database update --project src/Auth.SqlServer --startup-project samples/Auth.Server
```

AuthDb uses `auth.__EFMigrationsHistory`. Preview 13 includes migrations through GuestAccess. Back up before upgrading. DirectoryAttributes adds nullable JSON storage on each SCIM User row. Existing rows continue to expose the canonical mailbox until contact data is supplied. Downgrading drops the additional attributes. The earlier DirectoryLifecycle migration copies existing SCIM profiles and attributes provider sessions to the previously exclusive directory. Admin-created accounts keep host profile ownership. Resolve multiple sources and retained deletions before any downgrade to the single-directory schema. Review migration SQL before deploying to an existing database. Your business schema and migrations remain host-owned.

## 4. Provision one tenant

For a new database only, supply `Bootstrap__Email` and `Bootstrap__Password` privately to the sample for one offline run. Use a fresh platform address and a 15–128 character password. If you already have an administrator, skip bootstrap.

```sh
dotnet run --project samples/Auth.Server -- bootstrap-admin
unset Bootstrap__Email Bootstrap__Password
```

Start the sample from the library directory.

```sh
dotnet run --project samples/Auth.Server -- --urls https://localhost:7043
```

Use an HTTP client with a cookie jar. Send JSON POSTs to `https://admin.example.test:7043/api/platform` with these suffixes, in order. Substitute your own values for placeholders.

| Path | JSON body |
| --- | --- |
| /sign-in/email | `{"email":"<platform email>","password":"<platform password>"}` |
| /tenants | `{"slug":"one"}` |
| /tenants/one/users | `{"name":"Sam","email":"sam@example.test","password":"<new user password>"}` |
| /sign-out | `{}` |

The tenant defaults to admin-only registration. Creating the user does not sign them in. Stop the sample to free port 7043. Run your host with the same database settings and HTTPS certificate.

```sh
dotnet run --project /absolute/path/to/MyApi/MyApi.csproj --no-launch-profile -- --urls https://localhost:7043
```

## 5. Verify the host

Use `https://one.example.test:7043` for all of these requests. Start with an empty cookie jar and keep it through the sequence. Send JSON for POST requests.

| Request | Expected result |
| --- | --- |
| GET /api/auth/options | The response identifies slug one. |
| GET /account | 401 before login. |
| POST /api/auth/sign-in/email with Sam's email and password | A secure host-only session cookie for the default password flow. If you enabled MFA, finish the challenge first. |
| GET /api/auth/get-session | Sam's public profile and session metadata. |
| GET /account | 200 with Sam's name and tenant ID. |
| POST /api/auth/sign-out with `{}`, then GET /account | Session revoked and access returns 401 again. |

If options returns 404, check DNS, the actual Host header, parent domain and active tenant in the selected database. For a 403 check HTTPS and the Origin header, including the port. For a 401 after login check cookie storage, the hostname and the selected authentication scheme.

## Before extending the host

- Preserve the validated public host and HTTPS scheme through trusted proxies. Forward cookies and Set-Cookie separately. Keep browser requests same-origin. Protect custom state-changing endpoints against CSRF.
- Apply [current grants and resource checks](../README.md#permissions-plugin) to business data. The example checks sign-in only. Keep [administration](tenant-administration.md) and [audit access](audit.md) restricted.
- Review [security settings](security.md), configure durable shared Data Protection keys for replicas and provide a real [email sender](using-services.md) before enabling email flows. Keep test inboxes and credentials out of deployments.
- Register [optional modules](modules.md) before Build. Use [provisioning hooks](provisioning.md) for transactional host records. Test tenant separation, sign-out, failure paths and your actual providers before deployment.

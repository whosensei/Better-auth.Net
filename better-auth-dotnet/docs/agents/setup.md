# Run the sample server

Adding auth to your own application? Follow [the integration walkthrough](integration.md) for project references, multiple schemes and a complete Program.cs. This page uses the bundled Auth.Server sample.

Run commands from `better-auth-dotnet`. Install the .NET 10 SDK and dotnet-ef 10. Provide a SQL Server database and a trusted HTTPS certificate covering both sample hosts. Resolve both names to loopback for local testing.

## Configure SQL Server

```sh
export Auth__Domain=example.test
export ConnectionStrings__Auth="${AUTH_SQL_CONNECTION:?Set your development SQL connection string}"
```

The sample reads ConnectionStrings__Auth and Auth__Domain (for example example.test). Use a dedicated development database. Apply the migration using dotnet-ef 10 with both settings present.

```sh
dotnet ef database update --project src/Auth.SqlServer --startup-project samples/Auth.Server
```
## Platform setup

See [tenant administration and invitations](administration.md) for the registration modes, management routes, invitation delivery and policy overrides. See [user administration](administration.md) for the directory, timed suspension, session controls, password replacement, deletion and delegated access.

After applying migrations, supply `Bootstrap__Email` and `Bootstrap__Password` through the process environment for a single offline invocation. Use a password of 15 to 128 characters. This creates a new platform identity. Reusing an existing address fails without resetting its password.

```sh
dotnet run --project samples/Auth.Server -- bootstrap-admin
```

Remove the bootstrap variables before running the server. Configure local DNS and HTTPS for admin.example.test and one.example.test.

```sh
dotnet run --project samples/Auth.Server -- --urls https://localhost:7043
```

Use https://admin.example.test:7043/api/platform for the following requests. Preserve the host-only platform cookie between calls. Platform sessions expire after one hour.

| POST route | JSON input and behavior |
|---|---|
| /sign-in/email | Supply `email` and `password` for the platform identity |
| /tenants | `{"slug":"one"}` creates an active password tenant in admin-only mode. Set `registrationMode` to `public`, `invitation-only` or `admin-only`. Legacy `allowRegistration` remains supported. The creator and timestamp are recorded |
| /tenants/one/users | Supply `name`, `email` and `password` to provision an org user. Include `"isExternal":true` and `"externalType":"supplier"` or `"externalType":"invited"` for external accounts. The response excludes credentials and creates no user session |
| /sign-out | Revoke the platform session |

Sign in as the new user on https://one.example.test:7043/api/auth/sign-in/email. The integration tests use an in-process HTTPS client without local DNS setup.

| Route under /api/auth | Behavior |
|---|---|
| POST /sign-up/email | JSON name, email, password. Creates an org user and session atomically when registration and passwords are enabled |
| POST /sign-in/email | JSON email and password. Returns a public user and sets a secure host-only cookie |
| GET /get-session | Public user and session metadata or JSON null |
| POST /sign-out | Revokes the presented session in the current tenant and expires the cookie |

Current differences from upstream include required nonblank names, HTTP 409 for duplicate registration, cookie-first sign-in with an optional JWT exchange. Password hashes currently live on users. This is a development slice.

## Using the library in another ASP.NET Core project

Reference src/Auth.AspNetCore/Auth.AspNetCore.csproj. Apply the auth migrations, provision the tenant and serve the API over HTTPS on its subdomain. The example uses the Auth session scheme as the default.

```csharp
using Auth.AspNetCore;

builder.Services.AddAuth(connectionString, "example.test");
builder.Services.AddAuthentication("Auth").AddAuthSession();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapAuth();
app.MapGet("/account", (HttpContext http) => Results.Ok(http.User.Identity!.Name))
    .RequireAuthorization();
```

The handler supplies name, email, user identifier and tenant_id claims. The consuming application owns the protected routes. Platform operations require separate explicit registration through MapAuthPlatform.

Call `app.MapAuthPlatform()` only in a host that should serve administration. Finish the minimal application with `app.Run();`. The sample registers security and permissions. Add the [optional modules](modules.md) separately.

## Test the checkout


From the library root with .NET 10 and Docker running, execute the tests against a disposable SQL Server database.

```sh
sh tests/keycloak.sh --release
```

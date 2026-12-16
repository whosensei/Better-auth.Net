# Better Auth for .NET

Better Auth for .NET is an authentication library for ASP.NET Core applications. It lets you run sign-up, sign-in, and session management inside your application and store authentication data in SQL Server.

We're building an independent C# port inspired by [Better Auth](https://github.com/better-auth/better-auth), the TypeScript authentication framework. We use its authentication flows and plugin model as a starting point and adapt them to .NET dependency injection, ASP.NET Core authentication, and Entity Framework Core.

**Preview** · The library targets .NET 10 and SQL Server. The port is in progress. See the [operation comparison](docs/operation-parity.md) for differences from Better Auth.

## How it fits into your application

Your application chooses which plugins to enable. You can expose the library's HTTP endpoints or call its C# services directly from your own controllers. Your application decides which business data each signed-in user can access.

For example, if you host several customers on separate subdomains, each customer can have its own sign-in settings. The library scopes users and sessions to each tenant, so signing in to one workspace doesn't sign you in to another.

## What you can build

- **Account sign-in** with email and password, social providers, or passwordless authentication.
- **Account protection** with two-factor authentication, session revocation, and [authentication history](better-auth-dotnet/docs/audit.md).
- **API access** with API keys or JWTs.
- **Enterprise integrations** with federated sign-in and SCIM provisioning. See the [module guide](better-auth-dotnet/docs/modules.md) for configuration and current limitations.

## Get started

- **Try a working app.** Run the [ASP.NET Core and Next.js demo](auth-demo/README.md) to see a browser sign in and access a protected API.
- **Add authentication to an existing app.** Follow the [ASP.NET Core walkthrough](better-auth-dotnet/docs/host-integration.md) to reference the library, configure SQL Server, and test a protected route.
- **Use your own endpoints.** Learn how to [inject and call the C# services](better-auth-dotnet/docs/using-services.md) directly.

## Explore the code

The [library directory](better-auth-dotnet/README.md) contains the [source](better-auth-dotnet/src), [samples](better-auth-dotnet/samples), and [tests](better-auth-dotnet/tests). The [port design](docs/port-design.md) explains the goals behind the project.

Thanks to the Better Auth maintainers and contributors for the original framework and the work that inspired this port.

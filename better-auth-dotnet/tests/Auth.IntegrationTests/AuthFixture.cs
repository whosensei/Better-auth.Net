using Auth.Passwordless;
using Auth.Enterprise;
using Auth.ApiKeys;
using Auth.Scim;
using Auth.Core.Credentials;
using Auth.AspNetCore;
using Auth.Jwt;
using Auth.Security;
using Auth.Social;
using Auth.TwoFactor;
using System.Security.Cryptography;
using Auth.SqlServer;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Testcontainers.MsSql;

namespace Auth.IntegrationTests;

public sealed class AuthFixture : IAsyncLifetime
{
    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    public DateTimeOffset Now => clock.Now;
    internal TestSigningKeys SigningKeys { get; } = new();
    internal bool DisableSocial { get; set; }
    internal TwoFactorPolicy? FactorPolicyForOne { get; set; }
    internal bool RequireFactorForOne { get; set; }
    internal Guid Organization { get; } = Guid.NewGuid();
    internal Guid? Manager { get; set; }
    internal string[] TxtRecords { get; set; } = [];
    public TestInbox Inbox { get; } = new();

    private readonly TestClock clock = new();
    public void Advance(TimeSpan elapsed) => clock.Now += elapsed;

    private readonly MsSqlContainer sql = new MsSqlBuilder("mcr.microsoft.com/mssql/server:2022-latest").Build();
    private WebApplicationFactory<Program> factory = null!;

    public async ValueTask InitializeAsync()
    {
        await sql.StartAsync(TestContext.Current.CancellationToken);
        var connection = new SqlConnectionStringBuilder(sql.GetConnectionString()) { InitialCatalog = "AuthTests" };
        factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:Auth", connection.ConnectionString);
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<TimeProvider>(clock);
                services.AddSingleton(Inbox);
                services.AddControllers().AddApplicationPart(typeof(GuestTestController).Assembly);
                services.Configure<SecurityOptions>(options =>
                {
                    options.Platform = new SecurityPolicy { PasswordLifetime = TimeSpan.FromDays(365) };
                    options.ForTenant = (_, slug) => slug switch
                    {
                        "limited" => new() { RequestLimit = 3, SensitiveRequestLimit = 2 },
                        "screening" => new() { CheckPwnedPasswords = true },
                        "restricted" => new() { BlockedPasswordHashes = TestPasswordRange.CustomHashes },
                        _ => new() { SensitiveRequestLimit = 100 }
                    };
                });
                services.AddHttpClient(SecurityExtensions.PasswordClient)
                    .ConfigurePrimaryHttpMessageHandler(() => new TestPasswordRange());
                services.AddPasswordless(o => o.LinkPage = (_, slug) => new($"https://{slug}.example.test/confirm"));
                services.AddApiKeys(o =>
                {
                    o.Configurations = (_, _) => new Dictionary<string,ApiKeyPolicy>
                    {
                        ["team"] = new(Prefix: "org_", OrganizationOwned: true),
                        ["ci"] = new(Prefix: "ci_", Requests: 1)
                    };
                    o.ManagedOrganizations = (_, user, _) => user == Manager ? [Organization] : [];
                    o.OrganizationGrant = (_, org, config, permissions) =>
                        org == Organization && config == "team" && permissions.All(p => p == "report");
                    o.Authorize = (_, _, scopes) => scopes.All(s => s == "read");
                    o.ForTenant = (_, slug) => slug == "two" ? new(MaxQuota: 1, RefillSeconds: 60, RefillAmount: 1) : new(Requests: 2);
                });
                services.AddScim(o =>
                {
                    o.ForTenant = (_, slug) => [new("staff", "example.test", OpaqueToken.Hash(ModuleTests.Secret + slug))];
                    o.CanManage = (_, user) => user == Manager;
                    o.ApproveDomain = (_, domain) => domain == "example.test";
                });
                services.AddEnterprise(o =>
                {
                    o.ForTenant = (_, slug) => ModuleTests.Providers(slug);
                    o.CanManage = (_, user) => user == Manager;
                    o.Approve = (_, p) => p.Domain == "example.test" && p.Login?.Host == "id.test";
                    o.AllowDiscovery = (_, issuer) => issuer.AbsoluteUri == "https://accounts.google.com/";
                    o.ProviderLimit = _ => 1;
                    o.ResolveTxt = (_, _) => Task.FromResult(TxtRecords);
                    o.Certificate = (_, _) => ModuleTests.Certificate;
                });
                services.AddHttpClient(EnterpriseExtensions.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new TestProvider(SigningKeys,
                        new Microsoft.IdentityModel.Tokens.X509SecurityKey(ModuleTests.Certificate)));
                services.AddTwoFactor(options => options.ForTenant = (_, slug) =>
                    slug == "one" && FactorPolicyForOne != null ? FactorPolicyForOne : new TwoFactorPolicy
                {
                    Required = slug is "mandatory" or "mail" || (slug == "one" && RequireFactorForOne),
                    AllowTotp = slug != "mail",
                    AllowEmail = slug is "one" or "mail" or "social",
                    AllowRecoveryCodes = slug != "mail",
                    DeviceLifetime = slug is "one" or "two" ? TimeSpan.FromDays(1) : TimeSpan.Zero
                });
                services.Configure<AccountOptions>(options => options.AllowDeletion = (_, slug) => slug != "short");
                services.AddSocialLogin(options => options.ForTenant = (_, slug) =>
                    DisableSocial || slug == "short" ? null :
                        TestProvider.Policy(new Uri($"https://{slug}.example.test/callback"), slug == "social"));
                services.AddHttpClient(SocialExtensions.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new TestProvider());
                services.AddAuthJwt("https://issuer.example.test", "auth-tests", RandomNumberGenerator.GetBytes(32));
                services.Configure<TenantSessionOptions>(options =>
                    options.ForTenant = (_, slug) => slug == "short"
                        ? new() { Lifetime = TimeSpan.FromMinutes(10), MaximumLifetime = TimeSpan.FromMinutes(15) }
                        : new());
                services.AddCredentialEmails<TestEmailSender>(options =>
                    options.ForTenant = (_, slug) => new(RequireVerifiedEmail: slug == "verified"));
            });
            builder.UseSetting("Auth:Domain", "example.test");
        });
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        await db.Database.MigrateAsync(TestContext.Current.CancellationToken);
        await scope.ServiceProvider.CreatePlatformAdminAsync("owner@example.test", "platform-test-password",
            TestContext.Current.CancellationToken);
        foreach (var slug in new[] { "one", "two", "closed", "inactive", "verified", "short", "mandatory", "social", "mail", "restricted", "screening", "limited" })
            db.Tenants.Add(new Tenant
            {
                PasswordLifetimeSeconds = slug == "restricted" ? 3600 : null,
                FailureLimit = slug == "restricted" ? 3 : 5,
                FailureWindowMinutes = slug == "restricted" ? 2 : 10,
                LockDurationMinutes = slug == "restricted" ? 5 : 15,
                Slug = slug, Active = slug != "inactive", AllowPassword = slug != "social", AllowRegistration = slug != "closed"
            });
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    public WebApplicationFactory<Program> Factory => factory;

    public HttpClient Client(string slug) => factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri($"https://{slug}.example.test/api/auth/"),
        HandleCookies = false
    });

    public async ValueTask DisposeAsync()
    {
        if (factory != null)
            await factory.DisposeAsync();
        await sql.DisposeAsync();
    }
}

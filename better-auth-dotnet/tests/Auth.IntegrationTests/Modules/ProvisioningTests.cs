using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.SqlServer;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    private sealed class HostDirectory
    {
        internal Dictionary<string, Guid> Owners { get; } = [];
        internal List<ProvisioningRequest> Resolutions { get; } = [];
    }

    private sealed class EmployeeHooks(HostDirectory directory, AuthDb db) : IUserProvisioningHooks
    {
        private string? employee;

        public ValueTask<IdentityResolution> ResolveAsync(ProvisioningRequest input, CancellationToken ct)
        {
            directory.Resolutions.Add(input);
            if (input.Email.StartsWith("denied-", StringComparison.Ordinal))
                return ValueTask.FromResult(IdentityResolution.Reject);
            return ValueTask.FromResult(directory.Owners.TryGetValue(input.Email, out var id)
                ? IdentityResolution.Existing(id) : IdentityResolution.Default);
        }

        public async ValueTask<string?> BeforeCreateAsync(ProvisioningRequest input, CancellationToken ct)
        {
            if (input.Source == ProvisioningSource.Admin) return input.Name;
            if (input.Source == ProvisioningSource.Password) return null;
            db.Database.CurrentTransaction.ShouldBeNull();
            var key = input.Source == ProvisioningSource.Scim ? input.Profile?.EmployeeNumber : input.Subject;
            employee = await db.Database.SqlQuery<string>(
                $"SELECT FullName AS [Value] FROM dbo.HrDirectory WHERE TenantId = {input.TenantId} AND Employee = {key}")
                .SingleOrDefaultAsync(ct);
            return employee;
        }

        public async ValueTask<bool> BeforeCommitAsync(ProvisioningRequest input, Guid userId, bool created,
            DbTransaction transaction, CancellationToken ct)
        {
            if (input.Source == ProvisioningSource.Admin) return true;
            db.Database.CurrentTransaction!.GetDbTransaction().ShouldBeSameAs(transaction);
            if (created) employee.ShouldBe(input.Name);
            else employee.ShouldBeNull();
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"INSERT dbo.EmployeeProfile VALUES ({userId}, {input.Email}, {created})", ct);
            if (input.Email.StartsWith("throw-", StringComparison.Ordinal)) throw new Exception("private HR details");
            return !input.Email.StartsWith("rollback-", StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task HostProvisioningIsTenantScopedAndTransactional()
    {
        var directory = new HostDirectory();
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddSingleton(directory);
            services.AddScoped<IUserProvisioningHooks, EmployeeHooks>();
        }));
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        var tenant = db.Current!.Id;
        await db.Database.ExecuteSqlRawAsync("""
            CREATE TABLE dbo.HrDirectory(TenantId uniqueidentifier, Employee nvarchar(255), FullName nvarchar(200));
            CREATE TABLE dbo.EmployeeProfile(UserId uniqueidentifier PRIMARY KEY, Email nvarchar(254), Created bit);
            """, Ct);
        foreach (var key in new[] { "hr-sso@example.test", "rollback-sso@example.test", "E100", "E200", "E300" })
            await db.Database.ExecuteSqlInterpolatedAsync($"INSERT dbo.HrDirectory VALUES ({tenant}, {key}, N'HR Name')", Ct);

        HttpClient Client(string slug) => host.CreateClient(new()
        {
            BaseAddress = new Uri($"https://{slug}.example.test/api/auth/"), AllowAutoRedirect = false, HandleCookies = true
        });
        using var admin = Client("admin");
        (await admin.PostAsJsonAsync("/api/platform/sign-in/email",
            new { email = "owner@example.test", password = "platform-test-password" }, Ct)).EnsureSuccessStatusCode();
        async Task<Guid> Create(string email, string slug = "one")
        {
            var reply = await admin.PostAsJsonAsync($"/api/platform/tenants/{slug}/users",
                new { email, name = "Original", password = "local-password-123" }, Ct);
            reply.EnsureSuccessStatusCode();
            return (await reply.Content.ReadFromJsonAsync<UserResponse>(Ct))!.Id;
        }

        async Task<Guid?> LoginAs(string email, int expected, string provider = "oidc")
        {
            using var client = Client("one");
            var start = await client.PostAsJsonAsync("sign-in/sso", new EnterpriseRequest(provider), Ct);
            var query = QueryHelpers.ParseQuery((await start.Content.ReadFromJsonAsync<Uri>(Ct))!.Query);
            var code = $"{query["nonce"]}|{query["code_challenge"]}|{email}|ok";
            var reply = await client.GetAsync($"sso/callback/{provider}?state={query["state"]}&code={Uri.EscapeDataString(code)}", Ct);
            ((int)reply.StatusCode).ShouldBe(expected);
            var session = await client.GetStringAsync("get-session", Ct);
            if (expected != 200)
            {
                session.ShouldBe("null");
                return null;
            }
            var user = (await reply.Content.ReadFromJsonAsync<SignInOutcome>(Ct))!.User!;
            session.ShouldContain(user.Id.ToString());
            return user.Id;
        }

        using var scim = Client("one");
        scim.DefaultRequestHeaders.Authorization = new("Bearer", Secret + "one");
        async Task<Guid?> Provision(string email, string number, int expected)
        {
            const string extension = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
            var body = JsonSerializer.Serialize(new Dictionary<string,object>
            {
                ["schemas"] = new[] { "urn:ietf:params:scim:schemas:core:2.0:User", extension },
                ["userName"] = email, ["externalId"] = email, [extension] = new { employeeNumber = number }
            });
            using var content = new StringContent(body, System.Text.Encoding.UTF8, "application/scim+json");
            var reply = await scim.PostAsync("scim/v2/Users", content, Ct);
            ((int)reply.StatusCode).ShouldBe(expected);
            (await reply.Content.ReadAsStringAsync(Ct)).ShouldNotContain("private HR details");
            return expected == 201 ? (await reply.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id").GetGuid() : null;
        }

        await LoginAs("denied-sso@example.test", 403);
        await LoginAs("missing-hr@example.test", 403);
        await LoginAs("rollback-sso@example.test", 403);
        await Provision("denied-scim@example.test", "E100", 403);
        await Provision("missing-scim@example.test", "unknown", 403);
        await Provision("rollback-scim@example.test", "E200", 403);
        await Provision("throw-scim@example.test", "E300", 503);
        using var signup = Client("one");
        (await signup.PostAsJsonAsync("sign-up/email", new { email = "missing-password@example.test",
            name = "Test", password = "example-password-123" }, Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await db.Users.AnyAsync(u => u.Email.StartsWith("missing-") || u.Email.StartsWith("rollback-") ||
            u.Email.StartsWith("throw-") || u.Email.StartsWith("denied-"), Ct)).ShouldBeFalse();
        (await db.Database.SqlQueryRaw<int>("SELECT COUNT(*) AS [Value] FROM dbo.EmployeeProfile").SingleAsync(Ct)).ShouldBe(0);

        const string ssoEmail = "hr-sso@example.test";
        var first = await LoginAs(ssoEmail, 200);
        (await LoginAs(ssoEmail, 200)).ShouldBe(first);
        directory.Resolutions.Last().BoundUserId.ShouldBe(first);
        directory.Owners[ssoEmail] = Guid.NewGuid();
        await LoginAs(ssoEmail, 403);
        var second = await Provision("hr-scim@example.test", "E100", 201);
        (await LoginAs("hr-scim@example.test", 200, "managed")).ShouldBe(second);
        (await db.Users.CountAsync(u => (u.Id == first || u.Id == second) && u.Name == "HR Name", Ct)).ShouldBe(2);

        directory.Owners["alias@example.test"] = await Create("hr-original@example.test");
        (await LoginAs("alias@example.test", 200, "existing")).ShouldBe(directory.Owners["alias@example.test"]);
        (await db.Users.SingleAsync(u => u.Email == "hr-original@example.test", Ct)).EmailVerified.ShouldBeFalse();
        const string adopt = "adopt@example.test";
        directory.Owners[adopt] = await Create(adopt);
        (await Provision(adopt, "E400", 201)).ShouldBe(directory.Owners[adopt]);
        (await LoginAs(adopt, 200, "managed")).ShouldBe(directory.Owners[adopt]);
        (await db.Database.SqlQueryRaw<int>("SELECT COUNT(*) AS [Value] FROM dbo.EmployeeProfile").SingleAsync(Ct)).ShouldBe(4);

        // A rejected first link must leave an existing account and its original credentials intact.
        const string rollback = "rollback-link@example.test";
        var pending = await Create(rollback);
        directory.Owners[rollback] = pending;
        await LoginAs(rollback, 403, "existing");
        await Provision(rollback, "E500", 403);
        (await db.Set<FederationIdentity>().AnyAsync(i => i.UserId == pending, Ct)).ShouldBeFalse();
        (await db.Set<DirectoryUser>().AnyAsync(i => i.UserId == pending, Ct)).ShouldBeFalse();
        (await db.Users.AsNoTracking().SingleAsync(u => u.Id == pending, Ct)).EmailVerified.ShouldBeFalse();
        (await db.Database.SqlQueryRaw<int>("SELECT COUNT(*) AS [Value] FROM dbo.EmployeeProfile").SingleAsync(Ct)).ShouldBe(4);

        const string other = "foreign-employee@example.test";
        directory.Owners[other] = await Create(other, "two");
        await LoginAs(other, 403);
        await Provision(other, "E100", 403);
        (await db.Users.AnyAsync(u => u.Email == other, Ct)).ShouldBeFalse();
    }
}

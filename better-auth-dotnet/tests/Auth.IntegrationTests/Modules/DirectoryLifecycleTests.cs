using System.Data.Common;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Core.Credentials;
using Auth.Scim;
using Auth.SqlServer;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    [Fact]
    public async Task DirectoryMigrationBackfillsExistingAccounts()
    {
        using var scope = Scope();
        var source = scope.ServiceProvider.GetRequiredService<AuthDb>();
        var connection = new SqlConnectionStringBuilder(source.Database.GetConnectionString())
            { InitialCatalog = "Upgrade" + Guid.NewGuid().ToString("N") };
        await using var db = new AuthDb(new DbContextOptionsBuilder<AuthDb>()
            .UseSqlServer(connection.ConnectionString, sql => sql.MigrationsHistoryTable("__EFMigrationsHistory", "auth")).Options);
        await db.Database.MigrateAsync("20261213160000_EnterpriseLifecycle", Ct);
        var tenant = new Tenant { Slug = "upgrade", Active = true };
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT auth.Tenants(Id, Slug, Active, AllowRegistration, AllowPassword)
            VALUES ({tenant.Id}, {tenant.Slug}, 1, 0, 0)
            """, Ct);
        var user = new User { TenantId = tenant.Id, Name = "Legacy", Email = "legacy@example.test" };
        // Seed the historical schema without referencing columns introduced in later migrations.
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT auth.Users(TenantId, Id, Name, Email, CredentialVersion, DeviceTrustVersion,
                EmailVerified, TwoFactorEnabled, IsExternal, PasswordChangedAt, PasswordHash)
            VALUES ({tenant.Id}, {user.Id}, {user.Name}, {user.Email}, NEWID(), NEWID(), 0, 0, 0, SYSUTCDATETIME(), N'');
            INSERT auth.ScimUsers(TenantId, Directory, UserId, ExternalId, Active, Created, Modified)
            VALUES ({tenant.Id}, N'staff', {user.Id}, N'legacy', 1, SYSUTCDATETIME(), SYSUTCDATETIME())
            """, Ct);
        await db.Database.MigrateAsync("20261221185036_GenericOAuth", Ct);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT auth.Sessions(TenantId, UserId, TokenHash, RefreshTokenHash, CredentialVersion, TwoFactorVerified, ExpiresAt)
            VALUES ({tenant.Id}, {user.Id}, {Guid.NewGuid().ToString("N")}, {Guid.NewGuid().ToString("N")}, NEWID(), 0, DATEADD(day, 1, SYSUTCDATETIME()))
            """, Ct);
        await db.Database.MigrateAsync(Ct);
        (await db.BindAsync(tenant.Slug, Ct)).ShouldBeTrue();
        db.Current!.SlidingExpiration.ShouldBeNull();
        db.Current.RenewalIntervalMinutes.ShouldBeNull();
        var legacy = await db.Sessions.SingleAsync(Ct);
        legacy.RefreshExpiresAt.ShouldBe(legacy.ExpiresAt);
        db.Current!.GenericOAuthEnabled.ShouldBeNull();
        (await db.Users.SingleAsync(Ct)).PhoneNumber.ShouldBeNull();
        var row = await db.Set<DirectoryUser>().SingleAsync(Ct);
        row.Email.ShouldBe(user.Email);
        row.DisplayName.ShouldBe(user.Name);
        row.CreatedAccount.ShouldBeTrue();
        row.ManagesProfile.ShouldBeTrue();
        row.Deleted.ShouldBeFalse();
    }

    private sealed class LifecycleHooks : IUserProvisioningHooks
    {
        public Guid? Owner { get; set; }
        public bool Allow { get; set; } = true;
        public bool Fail { get; set; }
        public DirectoryChange? Last { get; private set; }
        public int Creates { get; private set; }

        public ValueTask<IdentityResolution> ResolveAsync(ProvisioningRequest request, CancellationToken ct) =>
            ValueTask.FromResult(Owner is Guid owner ? IdentityResolution.Existing(owner) : IdentityResolution.Default);

        public ValueTask<string?> BeforeCreateAsync(ProvisioningRequest request, CancellationToken ct)
        {
            Creates++;
            return ValueTask.FromResult<string?>(request.Name);
        }

        public ValueTask<bool> ReconcileDirectoryAsync(DirectoryChange change, DbTransaction transaction, CancellationToken ct)
        {
            transaction.Connection.ShouldNotBeNull();
            Last = change;
            if (Fail) throw new InvalidOperationException("Private host error");
            return ValueTask.FromResult(Allow);
        }
    }

    [Fact]
    public async Task IndependentSourcesPreserveOwnershipAndReconcileAccess()
    {
        var hooks = new LifecycleHooks();
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
        {
            s.AddScoped<IUserProvisioningHooks>(_ => hooks);
            s.Configure<ScimOptions>(o => o.ForTenant = (_, slug) => new[] { "staff", "branch", "managed", "purge" }
                .Select(id => new ScimDirectory(id, "example.test", OpaqueToken.Hash(Secret + slug + id),
                    ManageLinkedProfile: id == "managed", PurgeCreatedAccount: id == "purge")).ToArray());
        }));
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", System.Net.IPAddress.Loopback);
        var service = scope.ServiceProvider.GetRequiredService<IScimService>();
        const string email = "multidir@example.test";
        object Body(bool active = true, string name = "Primary") => new { userName = email, externalId = email, displayName = name, active };
        async Task<JsonElement> Send(string directory, string method, Guid? id = null, object? body = null, int status = 200)
        {
            var result = await service.ExecuteAsync(new(Secret + "one" + directory, "Users", method, id?.ToString(),
                body == null ? null : ScimDocument(method, "Users", body)), Ct);
            result.StatusCode.ShouldBe(status);
            return result.Value ?? default;
        }

        var id = (await Send("staff", "POST", body: Body(), status: 201)).GetProperty("id").GetGuid();
        await Send("staff", "PUT", id, new { userName = email, externalId = "replacement" }, 400);
        await Send("staff", "PUT", id, new { userName = email, externalId = email, displayName = "New primary" });
        (await db.Users.AsNoTracking().SingleAsync(u => u.Id == id, Ct)).Name.ShouldBe("New primary");
        await Send("staff", "PUT", id, Body());
        hooks.Owner = id;
        await Send("managed", "POST", body: Body(), status: 409);
        await Send("branch", "POST", body: Body(name: "Branch"), status: 201);
        await Send("branch", "PUT", id, Body(name: "New branch"));
        (await Send("branch", "GET", id)).GetProperty("displayName").GetString().ShouldBe("New branch");
        (await db.Users.AsNoTracking().SingleAsync(u => u.Id == id, Ct)).Name.ShouldBe("Primary");
        var rolePatch = new { Operations = new[] { new { op = "replace", path = "roles[type eq \"work\"].value", value = "staff" } } };
        await Send("branch", "PATCH", id, rolePatch);
        hooks.Last!.Current!.Profile!.Attributes!.Roles!.Single().Value.ShouldBe("staff");
        (await Send("staff", "GET", id)).TryGetProperty("roles", out _).ShouldBeFalse();
        hooks.Allow = false;
        await Send("branch", "PATCH", id, new { Operations = new[] { new { op = "remove", path = "roles" } } }, 403);
        hooks.Last!.Previous!.Profile!.Attributes!.Roles!.Single().Value.ShouldBe("staff");
        hooks.Allow = true;
        (await Send("branch", "GET", id)).GetProperty("roles")[0].GetProperty("value").GetString().ShouldBe("staff");
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(200);
        (await Login(email, provider: "branch")).StatusCode.ShouldBe(200);
        var sessions = db.Sessions.Where(s => s.UserId == id);
        (await sessions.CountAsync(Ct)).ShouldBe(2);
        hooks.Allow = false;
        await Send("staff", "DELETE", id, status: 403);
        (await sessions.CountAsync(Ct)).ShouldBe(2);
        hooks.Allow = true;
        hooks.Fail = true;
        await Send("staff", "PUT", id, Body(false), 503);
        hooks.Fail = false;
        (await Send("staff", "GET", id)).GetProperty("active").GetBoolean().ShouldBeTrue();
        await Send("staff", "PUT", id, Body(false));
        hooks.Last!.ActiveDirectories.ShouldBe(new[] { "branch" });
        (await sessions.SingleAsync(Ct)).Directory.ShouldBe("branch");
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(403);
        await Send("branch", "DELETE", id, status: 204);
        hooks.Last!.ActiveDirectories.ShouldBeEmpty();
        (await sessions.AnyAsync(Ct)).ShouldBeFalse();
        (await Login(email, provider: "branch")).StatusCode.ShouldBe(403);
        hooks.Owner = Guid.NewGuid();
        await Send("branch", "POST", body: Body(), status: 403);
        hooks.Owner = null;
        foreach (var directory in new[] { "branch", "staff" })
        {
            (await Send(directory, "POST", body: Body(), status: 201)).GetProperty("id").GetGuid().ShouldBe(id);
            hooks.Last!.Reprovisioned.ShouldBeTrue();
        }
        hooks.Creates.ShouldBe(1);
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(200);
        (await Login(email, provider: "branch")).StatusCode.ShouldBe(200);
        using var admin = host.CreateClient(new() { BaseAddress = new Uri("https://admin.example.test/api/platform/") });
        (await admin.PostAsJsonAsync("sign-in/email",
            new { email = "owner@example.test", password = "platform-test-password" }, Ct)).EnsureSuccessStatusCode();
        const string local = "preserved-owner@example.test";
        var created = await admin.PostAsJsonAsync("tenants/one/users", new { email = local, name = "Local" }, Ct);
        created.EnsureSuccessStatusCode();
        var owner = (await created.Content.ReadFromJsonAsync<UserResponse>(Ct))!.Id;
        (await Login(local, provider: "existing")).StatusCode.ShouldBe(200);
        hooks.Owner = owner;
        await Send("purge", "POST", body: new { userName = local, externalId = local, displayName = "Directory" }, status: 201);
        await Send("purge", "PUT", owner, new { userName = local, externalId = local, displayName = "Updated" });
        (await db.Users.AsNoTracking().SingleAsync(u => u.Id == owner, Ct)).Name.ShouldBe("Local");
        (await Login(local, provider: "existing")).StatusCode.ShouldBe(403);
        await Send("purge", "DELETE", owner, status: 204);
        hooks.Last!.AccountRemoved.ShouldBeFalse();
        (await db.Users.AnyAsync(u => u.Id == owner, Ct)).ShouldBeTrue();
        (await Login(local, provider: "existing")).StatusCode.ShouldBe(403);
        hooks.Owner = null;
        var purge = await Send("purge", "POST", body: new { userName = "purge@example.test" }, status: 201);
        var purged = purge.GetProperty("id").GetGuid();
        await Send("purge", "DELETE", purged, status: 204);
        hooks.Last!.AccountRemoved.ShouldBeTrue();
        (await db.Users.AnyAsync(u => u.Id == purged, Ct)).ShouldBeFalse();
    }
}

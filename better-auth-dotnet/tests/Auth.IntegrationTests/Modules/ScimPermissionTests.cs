using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Core.Credentials;
using Auth.Core.Users;
using Auth.Permissions;
using Auth.Permissions.Groups;
using Auth.Scim;
using Auth.SqlServer;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    private sealed class RoleState
    {
        internal bool Reject { get; set; }
        internal bool Fail { get; set; }
        internal List<ScimGroupRole> Rules { get; } = [];
    }

    private sealed class Mirror(AuthDb db, RoleState state) : IScimPermissionReconciler
    {
        public async ValueTask<bool> ReconcileAsync(Guid tenantId, IReadOnlyList<ScimUserRoles> users,
            DbTransaction transaction, CancellationToken cancellation)
        {
            db.Database.CurrentTransaction!.GetDbTransaction().ShouldBeSameAs(transaction);
            db.Current!.Id.ShouldBe(tenantId);
            foreach (var user in users)
            {
                await db.Database.ExecuteSqlInterpolatedAsync(
                    $"DELETE dbo.DirectoryGrants WHERE TenantId = {tenantId} AND UserId = {user.UserId}", cancellation);
                foreach (var source in user.Sources)
                    await db.Database.ExecuteSqlInterpolatedAsync($"""
                        INSERT dbo.DirectoryGrants VALUES
                            ({tenantId}, {user.UserId}, {source.Directory}, {source.GroupId}, {source.Role})
                        """, cancellation);
            }
            if (state.Fail) throw new InvalidOperationException("Private application failure");
            return !state.Reject;
        }
    }

    [Fact]
    public async Task ScimPermissionsTrackAllSourcesAndRollbackHostWrites()
    {
        var state = new RoleState();
        var hooks = new LifecycleHooks();
        using var setup = Scope();
        var db = setup.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        var tenant = db.Current!.Id;
        await db.Database.ExecuteSqlRawAsync("""
            CREATE TABLE dbo.DirectoryGrants(TenantId uniqueidentifier, UserId uniqueidentifier,
                Directory nvarchar(64), GroupId uniqueidentifier, RoleName nvarchar(128),
                PRIMARY KEY(TenantId, UserId, Directory, GroupId, RoleName))
            """, Ct);
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
        {
            s.AddSingleton(state);
            s.AddScoped<IScimPermissionReconciler, Mirror>();
            s.AddScoped<IUserProvisioningHooks>(_ => hooks);
            s.Configure<ScimOptions>(o =>
            {
                o.ForTenant = (_, slug) => new[] { "staff", "branch" }.Select(name =>
                    new ScimDirectory(name, "example.test", OpaqueToken.Hash(Secret + slug + name))).ToArray();
                o.GroupRoles = id => id == tenant ? state.Rules : [];
            });
            s.Configure<DirectoryPermissionOptions>(o => o.Tenants[tenant] = new()
            {
                ["reader"] = new(new Dictionary<string,int[]> { ["Reports"] = [1] }, ["alpha"]),
                ["editor"] = new(new Dictionary<string,int[]> { ["Reports"] = [3] }, ["beta"])
            });
        }));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var service = scope.ServiceProvider.GetRequiredService<IScimService>();
        var admin = scope.ServiceProvider.GetRequiredService<IScimConnections>();
        (await admin.ReconcilePermissionsAsync(cancellation: Ct)).StatusCode.ShouldBe(401);
        fixture.Manager = await Authenticate(scope, "mirror-admin@example.test");
        async Task Replay()
        {
            Guid? cursor = null;
            do
            {
                var page = await admin.ReconcilePermissionsAsync(cursor, Ct);
                page.StatusCode.ShouldBe(200);
                cursor = page.Value!.Next;
            } while (cursor != null);
        }
        const string email = "projected@example.test";
        object Profile(bool active) => new { userName = email, externalId = email, active,
            roles = new[] { new { value = "reader" } } };
        async Task<JsonElement> Send(string source, string resource, string method, Guid? id = null,
            object? body = null, int expected = 200)
        {
            var token = source is "staff" or "branch" ? Secret + "one" + source : source;
            var result = await service.ExecuteAsync(new(token, resource, method, id?.ToString(),
                body == null ? null : ScimDocument(method, resource, body)), Ct);
            result.StatusCode.ShouldBe(expected);
            return result.Value ?? default;
        }
        var user = (await Send("staff", "Users", "POST", body: Profile(true), expected: 201)).GetProperty("id").GetGuid();
        hooks.Owner = user;
        await Send("branch", "Users", "POST", body: Profile(true), expected: 201);
        var group = new { displayName = "reader" };
        var first = (await Send("staff", "Groups", "POST", body: group, expected: 201)).GetProperty("id").GetGuid();
        var second = (await Send("branch", "Groups", "POST", body: group, expected: 201)).GetProperty("id").GetGuid();
        var add = new { Operations = new[] { new { op = "add", path = "members", value = new[] { new { value = user } } } } };
        var remove = new { Operations = new[] { new { op = "remove", path = "members" } } };
        Task<int> Count() => db.Database.SqlQuery<int>($"""
            SELECT COUNT(*) AS [Value] FROM dbo.DirectoryGrants WHERE TenantId = {tenant} AND UserId = {user}
            """).SingleAsync(Ct);

        using var browser = host.CreateClient(new() { BaseAddress = new("https://one.example.test/api/auth/") });
        var start = await browser.PostAsJsonAsync("sign-in/sso", new EnterpriseRequest("managed"), Ct);
        var query = QueryHelpers.ParseQuery((await start.Content.ReadFromJsonAsync<Uri>(Ct))!.Query);
        var code = $"{query["nonce"]}|{query["code_challenge"]}|{email}|ok";
        (await browser.GetAsync($"sso/callback/managed?state={query["state"]}&code={Uri.EscapeDataString(code)}", Ct))
            .EnsureSuccessStatusCode();
        async Task Reports(HttpStatusCode expected) =>
            (await browser.GetAsync("/suppliers/alpha/reports", Ct)).StatusCode.ShouldBe(expected);
        state.Rules.Add(new("branch", first, "reader"));
        state.Rules.Add(new("staff", first, "unknown"));
        await Send("staff", "Groups", "PATCH", first, add);
        await Reports(HttpStatusCode.Forbidden);
        state.Rules.Clear();
        state.Rules.Add(new("staff", first, "reader"));
        state.Rules.Add(new("staff", first, "reader"));
        state.Rules.Add(new("branch", second, "reader"));
        state.Rules.Add(new("branch", second, "editor"));
        await Replay();
        (await Count()).ShouldBe(1);
        await Reports(HttpStatusCode.OK);
        await Send("branch", "Groups", "PATCH", second, add);
        (await Count()).ShouldBe(3);
        var scopedDb = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await scopedDb.BindAsync("one", Ct)).ShouldBeTrue();
        var subject = new TenantUser(tenant, user, UserClassification.Resolve(true, "supplier", ["supplier"])!);
        var reader = scope.ServiceProvider.GetRequiredService<IDirectoryRoleReader>();
        (await reader.ReadAsync(subject, Ct)).ShouldBe(["editor", "reader"]);
        (await reader.ReadAsync(subject with { TenantId = Guid.NewGuid() }, Ct)).ShouldBeEmpty();
        var evaluator = scope.ServiceProvider.GetRequiredService<PermissionEvaluator>();
        (await evaluator.AllowsAsync(subject, "Reports", PermissionAction.View, new(tenant, "supplier", "alpha"), Ct)).ShouldBeTrue();
        (await evaluator.AllowsAsync(subject, "Reports", PermissionAction.View, new(tenant, "supplier", "beta"), Ct)).ShouldBeFalse();
        (await evaluator.AllowsAsync(subject, "Reports", PermissionAction.Edit, new(tenant, "supplier", "alpha"), Ct)).ShouldBeFalse();

        state.Reject = true;
        var version = (await Send("staff", "Groups", "GET", first)).GetProperty("meta").GetProperty("version").GetString();
        await Send("staff", "Groups", "PATCH", first, remove, 403);
        var unchanged = await Send("staff", "Groups", "GET", first);
        unchanged.GetProperty("meta").GetProperty("version").GetString().ShouldBe(version);
        unchanged.GetProperty("members").GetArrayLength().ShouldBe(1);
        (await Count()).ShouldBe(3);
        state.Reject = false;
        state.Fail = true;
        await Send("branch", "Users", "PUT", user, Profile(false), 503);
        (await Count()).ShouldBe(3);
        state.Fail = false;
        await Send("staff", "Groups", "PUT", first, new { displayName = "renamed" });
        (await Count()).ShouldBe(2);
        await Reports(HttpStatusCode.OK);
        await Send("branch", "Users", "PUT", user, Profile(false));
        (await Count()).ShouldBe(0);
        await Reports(HttpStatusCode.Forbidden);
        await Send("branch", "Users", "PUT", user, Profile(true));
        await Reports(HttpStatusCode.OK);
        await Send("branch", "Groups", "DELETE", second, expected: 204);
        (await Count()).ShouldBe(0);
        await Reports(HttpStatusCode.Forbidden);
        await Send("staff", "Groups", "PATCH", first, add);
        await Reports(HttpStatusCode.OK);
        var another = (await Send("branch", "Groups", "POST", body: group, expected: 201)).GetProperty("id").GetGuid();
        state.Rules.Add(new("branch", another, "reader"));
        await Task.WhenAll(Send("staff", "Groups", "PATCH", first, remove),
            Send("branch", "Groups", "PATCH", another, add));
        (await Count()).ShouldBe(1);
        await Reports(HttpStatusCode.OK);
        await Send("branch", "Users", "DELETE", user, expected: 204);
        (await Count()).ShouldBe(0);
        await Reports(HttpStatusCode.Forbidden);
        await Send("staff", "Groups", "PATCH", first, add);
        state.Rules.Clear();
        await Reports(HttpStatusCode.Forbidden);
        state.Reject = true;
        (await admin.ReconcilePermissionsAsync(cancellation: Ct)).StatusCode.ShouldBe(403);
        (await Count()).ShouldBe(1);
        state.Reject = false;
        await Replay();
        (await Count()).ShouldBe(0);

        var managed = (await admin.CreateAsync(Connection(ScimScopes.UsersWrite, ScimScopes.GroupsWrite), Ct)).Value!;
        await Send(managed.Token, "Users", "POST", body: Profile(true), expected: 201);
        var third = (await Send(managed.Token, "Groups", "POST", body: group, expected: 201)).GetProperty("id").GetGuid();
        state.Rules.Add(new(managed.Connection.Id, third, "reader"));
        await Send(managed.Token, "Groups", "PATCH", third, add);
        await Reports(HttpStatusCode.OK);
        state.Reject = true;
        (await admin.DecommissionAsync(managed.Connection.Id, Ct)).StatusCode.ShouldBe(403);
        await Reports(HttpStatusCode.Forbidden);
        state.Reject = false;
        (await admin.DecommissionAsync(managed.Connection.Id, Ct)).StatusCode.ShouldBe(200);
        (await Count()).ShouldBe(0);
        var manual = host.Services.GetRequiredService<IOptionsMonitor<GroupPermissionOptions>>().CurrentValue;
        manual.Tenants[tenant] = [new() { Members = { [user] = [] }, Services = { ["Reports"] = [1] } }];
        await Reports(HttpStatusCode.OK);
        await Send("staff", "Groups", "DELETE", first, expected: 204);
        await Reports(HttpStatusCode.OK);
    }

    private sealed class CaptureRoles : IScimPermissionReconciler
    {
        internal List<ScimUserRoles> Users { get; } = [];
        public ValueTask<bool> ReconcileAsync(Guid tenantId, IReadOnlyList<ScimUserRoles> users,
            DbTransaction transaction, CancellationToken cancellation)
        {
            Users.AddRange(users);
            return ValueTask.FromResult(true);
        }
    }

    [Fact]
    public async Task ScimPermissionsReplayLargeMembershipWithoutTruncationOrDuplicateUsers()
    {
        using var setup = Scope("two");
        var db = setup.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("two", Ct)).ShouldBeTrue();
        var tenant = db.Current!.Id;
        var ids = new HashSet<Guid>();
        const string directory = "large-directory";
        for (var index = 0; index < 251; index++)
        {
            var user = new User { TenantId = tenant, Email = $"batch{index}@example.test", Name = "Member" };
            ids.Add(user.Id);
            db.Add(new DirectoryUser { TenantId = tenant, UserId = user.Id, User = user, Directory = directory,
                Email = user.Email, DisplayName = user.Name, Created = fixture.Now, Modified = fixture.Now, Active = true });
        }
        await db.SaveChangesAsync(Ct);
        var capture = new CaptureRoles();
        var mappings = new List<ScimGroupRole>();
        var bearer = OpaqueToken.Generate();
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
        {
            s.AddSingleton<IScimPermissionReconciler>(capture);
            s.Configure<ScimOptions>(o =>
            {
                o.ForTenant = (_, _) => [new(directory, "example.test", OpaqueToken.Hash(bearer))];
                o.GroupRoles = _ => mappings;
            });
        }));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("two", IPAddress.Loopback);
        var service = scope.ServiceProvider.GetRequiredService<IScimService>();
        var admin = scope.ServiceProvider.GetRequiredService<IScimConnections>();
        var body = ScimDocument("POST", "Groups", new { displayName = "All staff", members = ids.Select(value => new { value }) });
        var group = (await service.ExecuteAsync(new(bearer, "Groups", "POST", Body: body), Ct))
            .Value!.Value.GetProperty("id").GetGuid();
        capture.Users.Count.ShouldBe(ids.Count);
        capture.Users.All(u => u.Roles.Count == 0).ShouldBeTrue();
        mappings.Add(new(directory, group, "user"));
        capture.Users.Clear();
        fixture.Manager = await Authenticate(scope, "batch-manager@example.test", "two");
        Guid? cursor = null;
        do
        {
            var page = (await admin.ReconcilePermissionsAsync(cursor, Ct)).Value!;
            page.Count.ShouldBeInRange(1, 100);
            cursor = page.Next;
        } while (cursor != null);
        var mapped = capture.Users.Where(u => ids.Contains(u.UserId)).ToArray();
        mapped.Length.ShouldBe(ids.Count);
        mapped.Select(u => u.UserId).Distinct().Count().ShouldBe(ids.Count);
        mapped.All(u => u.Roles.SequenceEqual(["user"])).ShouldBeTrue();
        capture.Users.Clear();
        (await service.ExecuteAsync(new(bearer, "Groups", "DELETE", group.ToString()), Ct)).StatusCode.ShouldBe(204);
        capture.Users.Count.ShouldBe(ids.Count);
        capture.Users.All(u => u.Sources.Count == 0).ShouldBeTrue();
    }
}

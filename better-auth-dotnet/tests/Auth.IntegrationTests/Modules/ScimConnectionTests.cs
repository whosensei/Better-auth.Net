using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Core.Credentials;
using Auth.Scim;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using static Auth.Abstractions.ScimScopes;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    private ScimConnectionCreate Connection(params string[] scopes) =>
        new(Guid.NewGuid(), "HR", "example.test", new(scopes, fixture.Now.AddDays(1)));

    [Fact]
    public async Task ScimCatalogRequiresAdminAndEnforcesTenantScopesAndExpiry()
    {
        using var scope = Scope();
        var admin = scope.ServiceProvider.GetRequiredService<IScimConnections>();
        var service = scope.ServiceProvider.GetRequiredService<IScimService>();
        var create = Connection(UsersRead);
        (await admin.CreateAsync(create, Ct)).StatusCode.ShouldBe(401);
        var actor = await Authenticate(scope, "catalog-admin@example.test");
        (await admin.CreateAsync(create, Ct)).StatusCode.ShouldBe(403);
        fixture.Manager = actor;
        (await admin.CreateAsync(create with { Domain = "unapproved.test" }, Ct)).StatusCode.ShouldBe(403);
        foreach (var invalid in new[] { Connection(), Connection(UsersWrite, UsersWrite), Connection("scim.users.*"),
            create with { RequestId = Guid.Empty }, create with { Name = " " }, create with { Domain = "invalid" },
            create with { Grant = new([UsersRead], fixture.Now) } })
            (await admin.CreateAsync(invalid, Ct)).StatusCode.ShouldBe(400);
        var issued = (await admin.CreateAsync(create, Ct)).Value!;
        var id = issued.Connection.Id;
        (await admin.CreateAsync(create, Ct)).StatusCode.ShouldBe(409);
        (await admin.UpdateAsync(id, new("Payroll"), Ct)).Value!.Name.ShouldBe("Payroll");
        (await admin.ListAsync(Ct)).Value!.Single(c => c.Id == id).Name.ShouldBe("Payroll");
        issued.ToString().ShouldBe(nameof(ScimIssued));
        var read = new ScimRequest(issued.Token, "Users", "GET");
        (await service.ExecuteAsync(read, Ct)).StatusCode.ShouldBe(200);
        (await service.ExecuteAsync(read with { Resource = "Schemas" }, Ct)).StatusCode.ShouldBe(200);
        (await service.ExecuteAsync(read with { Resource = "Groups" }, Ct)).StatusCode.ShouldBe(403);
        foreach (var method in new[] { "POST", "PUT", "PATCH", "DELETE" })
            (await service.ExecuteAsync(read with { Method = method }, Ct)).StatusCode.ShouldBe(403);
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        var stored = await db.Set<ScimCredentialRow>().SingleAsync(c => c.Directory == id, Ct);
        (stored.Digest == OpaqueToken.Hash(issued.Token)).ShouldBeTrue();
        var detail = (await admin.GetAsync(id, Ct)).Value!;
        detail.Credentials.Single().LastUsed.ShouldBe(fixture.Now);
        var json = JsonSerializer.Serialize(detail);
        (json.Contains(issued.Token) || json.Contains(stored.Digest)).ShouldBeFalse();
        using var other = Scope("two");
        (await other.ServiceProvider.GetRequiredService<IScimService>().ExecuteAsync(read, Ct)).StatusCode.ShouldBe(401);
        fixture.Manager = await Authenticate(other, "other-manager@example.test", "two");
        var remote = other.ServiceProvider.GetRequiredService<IScimConnections>();
        (await remote.GetAsync(id, Ct)).StatusCode.ShouldBe(404);
        (await remote.RotateAsync(id, new(create.Grant), Ct)).StatusCode.ShouldBe(404);
        (await remote.DecommissionAsync(id, Ct)).StatusCode.ShouldBe(404);
        fixture.Manager = actor;
        var rotation = new ScimRotation(new([GroupsRead, GroupsWrite], fixture.Now.AddMinutes(1)));
        var second = (await admin.RotateAsync(id, rotation, Ct)).Value!;
        var groups = new ScimRequest(second.Token, "Groups", "GET");
        (await service.ExecuteAsync(groups, Ct)).StatusCode.ShouldBe(200);
        (await service.ExecuteAsync(groups with { Resource = "Users" }, Ct)).StatusCode.ShouldBe(403);
        (await service.ExecuteAsync(read, Ct)).StatusCode.ShouldBe(200);
        (await admin.RotateAsync(id, rotation, Ct)).StatusCode.ShouldBe(409);
        fixture.Advance(TimeSpan.FromMinutes(1));
        try
        {
            (await service.ExecuteAsync(groups, Ct)).StatusCode.ShouldBe(401);
            var third = (await admin.RotateAsync(id, new(create.Grant), Ct)).Value!;
            var replacement = (await admin.RotateAsync(id, new(create.Grant, third.Credential.Id), Ct)).Value!;
            (await service.ExecuteAsync(read with { Bearer = third.Token }, Ct)).StatusCode.ShouldBe(401);
            (await service.ExecuteAsync(read with { Bearer = replacement.Token }, Ct)).StatusCode.ShouldBe(200);
            (await admin.RevokeAsync(id, issued.Credential.Id, Ct)).StatusCode.ShouldBe(200);
            (await service.ExecuteAsync(read, Ct)).StatusCode.ShouldBe(401);
            var events = (await admin.EventsAsync(id, cancellation: Ct)).Value!;
            events.First().Action.ShouldBe("created");
            events.Last().Action.ShouldBe("revoked");
            events.All(e => e.Actor == actor).ShouldBeTrue();
            (await admin.EventsAsync(id, events[^2].Sequence, Ct)).Value!.Single().ShouldBe(events.Last());
        }
        finally { fixture.Advance(TimeSpan.FromMinutes(-1)); }
    }

    [Fact]
    public async Task ScimRetirementDisablesBeforeCleanupAndRetriesWithoutDeletingAccounts()
    {
        var hooks = new LifecycleHooks();
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.AddScoped<IUserProvisioningHooks>(_ => hooks)));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var admin = scope.ServiceProvider.GetRequiredService<IScimConnections>();
        var service = scope.ServiceProvider.GetRequiredService<IScimService>();
        fixture.Manager = await Authenticate(scope, "retirement-admin@example.test");
        var input = Connection(UsersWrite, GroupsWrite);
        var issued = (await admin.CreateAsync(input, Ct)).Value!;
        var id = issued.Connection.Id;
        var request = new ScimRequest(issued.Token, "Users", "POST", Body: ScimDocument("POST", "Users",
            new { userName = "retiring@example.test", externalId = "employee" }));
        var user = (await service.ExecuteAsync(request, Ct)).Value!.Value.GetProperty("id").GetGuid();
        (await service.ExecuteAsync(request with { Method = "GET" }, Ct)).StatusCode.ShouldBe(403);
        var group = ScimDocument("POST", "Groups", new { displayName = "Staff", members = new[] { new { value = user } } });
        (await service.ExecuteAsync(request with { Resource = "Groups", Body = group }, Ct)).StatusCode.ShouldBe(201);
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        (await db.ActiveAssignments.AnyAsync(u => u.UserId == user, Ct)).ShouldBeTrue();
        hooks.Allow = false;
        (await admin.DecommissionAsync(id, Ct)).StatusCode.ShouldBe(403);
        (await service.ExecuteAsync(request, Ct)).StatusCode.ShouldBe(401);
        (await db.ActiveAssignments.AnyAsync(u => u.UserId == user, Ct)).ShouldBeFalse();
        (await admin.RotateAsync(id, new(input.Grant), Ct)).StatusCode.ShouldBe(409);
        var disabled = (await admin.GetAsync(id, Ct)).Value!;
        disabled.Connection.Disabled.ShouldNotBeNull();
        disabled.Connection.Completed.ShouldBeNull();
        disabled.Credentials.Single().Revoked.ShouldNotBeNull();
        hooks.Allow = true;
        (await admin.DecommissionAsync(id, Ct)).Value!.Completed.ShouldNotBeNull();
        (await admin.DecommissionAsync(id, Ct)).StatusCode.ShouldBe(200);
        (await db.Users.AnyAsync(u => u.Id == user, Ct)).ShouldBeTrue();
        (await db.Set<DirectoryUser>().SingleAsync(u => u.UserId == user, Ct)).Deleted.ShouldBeTrue();
        (await db.Set<DirectoryGroup>().AnyAsync(g => g.Directory == id, Ct)).ShouldBeFalse();
        (await admin.EventsAsync(id, cancellation: Ct)).Value!.Length.ShouldBe(3);
    }

    private sealed class RevokeDuringResolution(Func<Task> revoke) : IUserProvisioningHooks
    {
        public async ValueTask<IdentityResolution> ResolveAsync(ProvisioningRequest request, CancellationToken cancellation)
        {
            await revoke();
            return IdentityResolution.Default;
        }
    }

    [Fact]
    public async Task ScimWriteRechecksRevocationInsideTheTransaction()
    {
        using var scope = Scope();
        fixture.Manager = await Authenticate(scope, "scim-fence@example.test");
        var admin = scope.ServiceProvider.GetRequiredService<IScimConnections>();
        var issued = (await admin.CreateAsync(Connection(UsersWrite), Ct)).Value!;
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.AddSingleton<IUserProvisioningHooks>(new RevokeDuringResolution(async () =>
                (await admin.RevokeAsync(issued.Connection.Id, issued.Credential.Id, Ct)).StatusCode.ShouldBe(200)))));
        using var provisioner = host.Services.CreateScope();
        provisioner.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var service = provisioner.ServiceProvider.GetRequiredService<IScimService>();
        var body = ScimDocument("POST", "Users", new { userName = "fenced@example.test" });
        (await service.ExecuteAsync(new(issued.Token, "Users", "POST", Body: body), Ct)).StatusCode.ShouldBe(401);
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        (await db.Users.AnyAsync(u => u.Email == "fenced@example.test", Ct)).ShouldBeFalse();
    }

    [Fact]
    public async Task ManagedScimHttpRotationSerializesCompetingIssuers()
    {
        using var client = fixture.Factory.CreateClient(new() { BaseAddress = new("https://one.example.test/api/auth/") });
        const string path = "scim/connections";
        const string email = "catalog-http@example.test";
        (await client.PostAsJsonAsync("email-otp/send-verification-otp", new { email }, Ct)).EnsureSuccessStatusCode();
        var login = await client.PostAsJsonAsync("sign-in/email-otp",
            new { email, code = fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp) }, Ct);
        fixture.Manager = (await login.Content.ReadFromJsonAsync<SignInOutcome>(Ct))!.User!.Id;
        var create = Connection(UsersRead);
        var replies = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => client.PostAsJsonAsync(path, create, Ct)));
        replies.Count(r => r.StatusCode == HttpStatusCode.Conflict).ShouldBe(1);
        var response = replies.Single(r => r.StatusCode == HttpStatusCode.Created);
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();
        var issued = (await response.Content.ReadFromJsonAsync<ScimIssued>(Ct))!;
        var url = path + "/" + issued.Connection.Id;
        (await client.GetAsync(path, Ct)).EnsureSuccessStatusCode();
        (await client.PatchAsJsonAsync(url, new ScimConnectionUpdate("Other HR"), Ct)).EnsureSuccessStatusCode();
        var rotate = new ScimRotation(create.Grant);
        var results = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => client.PostAsJsonAsync(url + "/rotate", rotate, Ct)));
        results.Count(r => r.StatusCode == HttpStatusCode.Created).ShouldBe(1);
        results.Count(r => r.StatusCode == HttpStatusCode.Conflict).ShouldBe(2);
        (await client.GetFromJsonAsync<ScimConnectionDetail>(url, Ct))!.Credentials.Length.ShouldBe(2);
        using var provisioning = fixture.Client("one");
        provisioning.DefaultRequestHeaders.Authorization = new("Bearer", issued.Token);
        (await provisioning.GetAsync(path, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await provisioning.GetAsync("scim/v2/Users", Ct)).EnsureSuccessStatusCode();
        (await provisioning.GetAsync("scim/v2/Groups", Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await client.PostAsync(url + "/revoke/" + issued.Credential.Id, null, Ct)).EnsureSuccessStatusCode();
        (await provisioning.GetAsync("scim/v2/Users", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.GetAsync(url + "/events?after=0", Ct)).EnsureSuccessStatusCode();
        (await client.DeleteAsync(url, Ct)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task StaticAndVerifiedOAuthGrantsAreBoundToTenantDirectoryAndExpiry()
    {
        var token = OpaqueToken.Generate();
        var old = OpaqueToken.Generate();
        var calls = 0;
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(s => s.Configure<ScimOptions>(o =>
        {
            o.ForTenant = (_, _) => [new("source", "example.test", Credentials:
                [new(OpaqueToken.Hash(token), [GroupsRead]), new(OpaqueToken.Hash(old), [UsersRead], fixture.Now)])];
            o.VerifyOAuth = (tenant, bearer, _) =>
            {
                calls++;
                if (bearer == "unavailable") throw new InvalidOperationException();
                return Task.FromResult<ScimOAuthPrincipal?>(new(bearer == "other" ? Guid.NewGuid() : tenant,
                    bearer == "unknown" ? "missing" : "source", bearer == "invalid" ? ["bad"] : [UsersRead],
                    bearer == "expired" ? fixture.Now : fixture.Now.AddMinutes(1)));
            };
        })));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var service = scope.ServiceProvider.GetRequiredService<IScimService>();
        async Task<int> Read(string bearer, string resource = "Users") =>
            (await service.ExecuteAsync(new(bearer, resource, "GET"), Ct)).StatusCode;
        (await Read(token, "Groups")).ShouldBe(200);
        (await Read(token)).ShouldBe(403);
        (await Read(old)).ShouldBe(401);
        (await Read("scim_mc_" + OpaqueToken.Generate())).ShouldBe(401);
        calls.ShouldBe(0);
        (await Read("verified")).ShouldBe(200);
        (await Read("verified", "Groups")).ShouldBe(403);
        foreach (var value in new[] { "other", "unknown", "expired", "invalid" }) (await Read(value)).ShouldBe(401);
        (await Read("unavailable")).ShouldBe(503);
    }
}

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Users;
using Auth.Permissions;
using Auth.Permissions.Groups;
using Microsoft.AspNetCore.Mvc.Testing;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Auth.IntegrationTests;

public class PermissionTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private sealed class UnavailableProvider : IPermissionProvider
    {
        public ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(
            TenantUser subject, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Provider unavailable");
    }

    [Fact]
    public async Task ProviderFailureDeniesAccess()
    {
        await using var host = fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddPermissions<UnavailableProvider>()));
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://one.example.test")
        });
        const string path = "/suppliers/alpha/reports";
        (await client.GetAsync(path, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var user = new { name = "Lee", email = "lee@example.test", password = "test-password" };
        var response = await client.PostAsJsonAsync("/api/auth/sign-up/email", user, Cancellation);
        response.EnsureSuccessStatusCode();
        (await client.GetAsync(path, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task SupplierAccessFollowsCurrentGroupMembership()
    {
        using var admin = fixture.Client("admin");
        var owner = new { email = "owner@example.test", password = "platform-test-password" };
        var login = await admin.PostAsJsonAsync("/api/platform/sign-in/email", owner, Cancellation);
        admin.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);

        var input = new
        {
            email = "alex@supplier.test", password = "supplier-password", name = "Alex",
            isExternal = true, externalType = "supplier"
        };
        const string create = "/api/platform/tenants/one/users";
        var invalid = await admin.PostAsJsonAsync(create, input with { externalType = "unknown" }, Cancellation);
        invalid.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var response = await admin.PostAsJsonAsync(create, input, Cancellation);
        response.StatusCode.ShouldBe(HttpStatusCode.Created);
        var user = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        user.GetProperty("externalType").GetString().ShouldBe("supplier");
        var id = user.GetProperty("id").GetGuid();

        using var client = fixture.Client("one");
        var signIn = await client.PostAsJsonAsync("sign-in/email", input, Cancellation);
        client.DefaultRequestHeaders.Add("Cookie", signIn.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        const string reports = "/suppliers/alpha/reports";
        (await client.GetAsync(reports, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        using var scope = fixture.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        var tenant = await db.Tenants.SingleAsync(t => t.Slug == "one", Cancellation);
        var options = fixture.Factory.Services.GetRequiredService<IOptionsMonitor<GroupPermissionOptions>>();
        var group = new PermissionGroup { Services = { ["Reports"] = [1] }, Members = { [id] = ["alpha"] } };
        options.CurrentValue.Tenants[tenant.Id] = [group];

        (await client.GetAsync(reports, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await client.GetAsync("/suppliers/beta/reports", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        group.Services["Reports"] = [3];
        (await client.GetAsync(reports, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        group.Services["Reports"] = [1];
        group.Members.Remove(id);
        (await client.GetAsync(reports, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task PublicRegistrationCannotSelectAnExternalIdentity()
    {
        using var client = fixture.Client("one");
        var input = new { email = "org@example.test", name = "Org", password = "org-password",
            isExternal = true, externalType = "supplier" };
        var response = await client.PostAsJsonAsync("sign-up/email", input, Cancellation);
        var result = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        result.GetProperty("user").GetProperty("isExternal").GetBoolean().ShouldBeFalse();
    }
}

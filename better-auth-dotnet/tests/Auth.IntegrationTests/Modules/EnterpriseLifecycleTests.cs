using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using Auth.Abstractions;
using Auth.Enterprise;
using Auth.Core.Credentials;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    private async Task<Guid> Authenticate(IServiceScope scope, string email, string slug = "one")
    {
        var mail = scope.ServiceProvider.GetRequiredService<IPasswordlessService>();
        (await mail.SendAsync(new(email), Ct)).StatusCode.ShouldBe(200);
        var result = await mail.SignInAsync(new(email, fixture.Inbox.Latest(slug, email, CredentialPurpose.SignInOtp)), false, Ct);
        return result.Value!.User!.Id;
    }

    [Fact]
    public async Task OrganizationOwnershipSurvivesManagerChange()
    {
        using var first = Scope();
        using var second = Scope();
        var user = await Authenticate(first, "original@example.test");
        var next = await Authenticate(second, "successor@example.test");
        var keys = first.ServiceProvider.GetRequiredService<IApiKeyService>();
        var other = second.ServiceProvider.GetRequiredService<IApiKeyService>();
        var input = new ApiKeyCreate("reports", ["report"], ConfigId: "team", OrganizationId: fixture.Organization);
        (await keys.CreateAsync(input, Ct)).StatusCode.ShouldBe(403);
        fixture.Manager = user;
        (await keys.CreateAsync(input with { Permissions = ["write"] }, Ct)).StatusCode.ShouldBe(403);
        var issued = (await keys.CreateAsync(input, Ct)).Value!;
        issued.Key.ShouldStartWith("org_");
        issued.Info.UserId.ShouldBeNull();
        var personal = (await keys.CreateAsync(new("ci", ConfigId: "ci"), Ct)).Value!;
        personal.Key.ShouldStartWith("ci_");
        (await keys.VerifyAsync(personal.Key, [], Ct)).StatusCode.ShouldBe(200);
        (await keys.VerifyAsync(personal.Key, [], Ct)).StatusCode.ShouldBe(429);
        fixture.Manager = next;
        (await keys.GetAsync(issued.Info.Id, Ct)).StatusCode.ShouldBe(404);
        (await other.ListAsync(fixture.Organization, "team", Ct)).Value!.Single().Id.ShouldBe(issued.Info.Id);
        (await other.UpdateAsync(new(issued.Info.Id, "team reports"), Ct)).StatusCode.ShouldBe(200);
        var principal = (await other.VerifyAsync(issued.Key, ["report"], Ct)).Value!;
        principal.OrganizationId.ShouldBe(fixture.Organization);
        principal.ConfigId.ShouldBe("team");
        (await other.DeleteAsync(issued.Info.Id, Ct)).StatusCode.ShouldBe(200);
        (await keys.VerifyAsync(issued.Key, [], Ct)).StatusCode.ShouldBe(401);
    }

    [Fact]
    public async Task DomainProofIsBoundToTheCurrentRegistration()
    {
        using var scope = Scope();
        var management = scope.ServiceProvider.GetRequiredService<IProviderManagement>();
        var enterprise = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        var input = new ProviderRegistration("new-id", "example.test", "https://accounts.google.com", "google-test",
            new("https://id.test/login"), new("https://one.example.test/api/auth/sso/callback/new-id"),
            new("https://id.test/token"), new("https://id.test/keys"), "fixture-secret", AllowRegistration: true,
            Mapping: new("mailbox", "department", "confirmed"), OidcOptions: new(["openid", "email", "staff"]));
        (await management.RegisterAsync(input, Ct)).StatusCode.ShouldBe(401);
        var actor = await Authenticate(scope, "operator@example.test");
        (await management.RegisterAsync(input, Ct)).StatusCode.ShouldBe(403);
        fixture.Manager = actor;
        (await management.RegisterAsync(input with { Domain = "invalid" }, Ct)).StatusCode.ShouldBe(400);
        foreach (var invalid in new[] { input with { OidcOptions = new(["email"]) },
            input with { OidcOptions = new(["openid", "bad scope"]) },
            input with { OidcOptions = new(TokenAuthentication: "unknown") },
            input with { OidcOptions = new(UserInfo: new("http://id.test/userinfo")) },
            input with { Mapping = new(DirectoryExternalId: "employee") }, input with { Mapping = new(Email: "") },
            input with { Mapping = new(Email: "other") },
            input with { NameIdFormat = "urn:invalid" } })
            (await management.RegisterAsync(invalid, Ct)).StatusCode.ShouldBe(400);
        var old = (await management.RegisterAsync(input, Ct)).Value!;
        var proof = (await management.RegisterAsync(input, Ct)).Value!;
        proof.Host.ShouldBe("_better-auth-token-new-id.example.test");
        fixture.TxtRecords = [old.Value];
        (await management.VerifyAsync(input.Id, Ct)).StatusCode.ShouldBe(403);
        (await enterprise.BeginAsync(new(input.Id), Ct)).StatusCode.ShouldBe(404);
        fixture.TxtRecords = [proof.Value];
        (await management.VerifyAsync(input.Id, Ct)).StatusCode.ShouldBe(200);
        (await Login("dynamic@example.test", "unconfirmed", input.Id)).StatusCode.ShouldBe(401);
        (await Login("dynamic@example.test", "mismatch", input.Id)).Value!.User!.Name.ShouldBe("Engineering");
        using var other = Scope("two");
        (await other.ServiceProvider.GetRequiredService<IEnterpriseService>().BeginAsync(new(input.Id), Ct)).StatusCode.ShouldBe(404);
        (await management.DeleteAsync(input.Id, Ct)).StatusCode.ShouldBe(200);
        (await enterprise.BeginAsync(new(input.Id), Ct)).StatusCode.ShouldBe(404);
    }

    [Fact]
    public async Task ExtendedDirectoryProjectionAndCompoundFilters()
    {
        using var scope = Scope();
        var scim = scope.ServiceProvider.GetRequiredService<IScimService>();
        const string extension = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
        var request = new ScimRequest(Secret + "one", "Users", "GET");
        var boss = await scim.ExecuteAsync(request with { Method = "POST",
            Body = JsonSerializer.SerializeToElement(new { schemas = new[] { UserSchema }, userName = "boss@example.test" }) }, Ct);
        var manager = boss.Value!.Value.GetProperty("id").GetGuid();
        var body = new Dictionary<string,object>
        {
            ["schemas"] = new[] { UserSchema, extension }, ["userName"] = "employee@example.test", ["title"] = "Engineer", ["locale"] = "en",
            ["userType"] = "employee", ["preferredLanguage"] = "en", ["timezone"] = "Asia/Kolkata",
            [extension] = new { employeeNumber = "42", costCenter = "Dev", organization = "HQ", division = "A",
                department = "Platform", manager = new { value = manager } }
        };
        var created = await scim.ExecuteAsync(request with { Method = "POST", Body = JsonSerializer.SerializeToElement(body) }, Ct);
        var id = created.Value!.Value.GetProperty("id").GetString();
        var query = request with { Filter = extension + ":department eq \"Platform\" and active eq true and title eq \"Engineer\"",
            Attributes = "userName," + extension + ":employeeNumber" };
        var page = (await scim.ExecuteAsync(query, Ct)).Value!.Value;
        var row = page.GetProperty("Resources").EnumerateArray().Single();
        row.GetProperty(extension).GetProperty("employeeNumber").GetString().ShouldBe("42");
        row.TryGetProperty("title", out _).ShouldBeFalse();
        var patch = JsonSerializer.SerializeToElement(new { schemas = new[] { PatchSchema }, Operations = new[] {
            new { op = "replace", path = extension + ":department", value = "Operations" } } });
        (await scim.ExecuteAsync(request with { Method = "PATCH", Id = id, Body = patch }, Ct)).StatusCode.ShouldBe(200);
        (await scim.ExecuteAsync(query, Ct)).Value!.Value.GetProperty("totalResults").GetInt32().ShouldBe(0);
        (await scim.ExecuteAsync(query with { ExcludedAttributes = "userName" }, Ct)).StatusCode.ShouldBe(400);
        (await scim.ExecuteAsync(request with { Method = "DELETE", Id = manager.ToString() }, Ct)).StatusCode.ShouldBe(204);
        var current = (await scim.ExecuteAsync(request with { Id = id }, Ct)).Value!.Value;
        current.GetProperty(extension).TryGetProperty("manager", out _).ShouldBeFalse();
    }
}

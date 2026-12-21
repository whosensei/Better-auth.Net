using System.Net;
using System.Text;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Enterprise;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    [Fact]
    public async Task MappedSubjectsRequireVerifiedProfilesAndActiveDirectoryAssignments()
    {
        const string email = "mapped@example.test";
        const string persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
        var directory = new HostDirectory();
        var provider = Providers("one")[0];
        var saml = Providers("one").Single(p => p.Id == "saml") with
        {
            NameIdFormat = persistent, Mapping = new("corporateMail", EmailVerified: "verified",
                FirstName: "first", LastName: "last")
        };
        var mapped = provider with
        {
            Directory = "staff", Mapping = new("mailbox", EmailVerified: "confirmed", DirectoryExternalId: "employee",
                Extra: new Dictionary<string,string> { ["team"] = "department" }),
            OidcOptions = new(["openid", "email", "employee.read"])
        };
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddSingleton(directory);
            services.AddScoped<IUserProvisioningHooks, LiveHooks>();
            services.Configure<EnterpriseOptions>(o => o.ForTenant = (_, slug) => slug == "one" ? [mapped, saml] : []);
        }));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var service = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        var scim = scope.ServiceProvider.GetRequiredService<IScimService>();
        async Task<AuthResult<SignInOutcome>> SignIn(string scenario)
        {
            var url = (await service.BeginAsync(new("oidc"), Ct)).Value!;
            var query = QueryHelpers.ParseQuery(url.Query);
            query["scope"].ToString().ShouldBe("openid email employee.read");
            var code = $"{query["nonce"]}|{query["code_challenge"]}|{email}|{scenario}";
            return await service.CompleteAsync(new("oidc", query["state"].ToString(), code), Ct);
        }

        (await SignIn("ok")).StatusCode.ShouldBe(403);
        var body = ScimDocument("POST", "Users", new { userName = email, externalId = "E-41" });
        var id = (await scim.ExecuteAsync(new(Secret + "one", "Users", "POST", Body: body), Ct))
            .Value!.Value.GetProperty("id").GetGuid();
        (await SignIn("missing-employee")).StatusCode.ShouldBe(401);
        (await SignIn("unconfirmed")).StatusCode.ShouldBe(401);
        (await SignIn("ok")).Value!.User!.Id.ShouldBe(id);
        var input = directory.Resolutions.Last();
        input.Subject.ShouldBe(email);
        input.DirectoryExternalId.ShouldBe("E-41");
        input.Attributes!.Single().Value.ShouldBe("Engineering");
        (await SignIn("replacement")).StatusCode.ShouldBe(403);
        (await SignIn("ok")).Value!.User!.Id.ShouldBe(id);
        (await scim.ExecuteAsync(new(Secret + "one", "Users", "DELETE", id.ToString()), Ct)).StatusCode.ShouldBe(204);
        (await SignIn("ok")).StatusCode.ShouldBe(403);

        mapped = provider with { OidcOptions = new(UserInfo: new("https://id.test/userinfo")) };
        (await SignInProfile("wrong-profile")).StatusCode.ShouldBe(401);
        (await SignInProfile("identity-only")).StatusCode.ShouldBe(401);
        (await SignInProfile("profile")).StatusCode.ShouldBe(200);
        async Task<AuthResult<SignInOutcome>> SignInProfile(string scenario)
        {
            var query = QueryHelpers.ParseQuery((await service.BeginAsync(new("oidc"), Ct)).Value!.Query);
            var code = $"{query["nonce"]}|{query["code_challenge"]}|info@example.test|{scenario}";
            return await service.CompleteAsync(new("oidc", query["state"].ToString(), code), Ct);
        }

        (await service.MetadataAsync("saml", Ct)).Value!.ShouldContain(persistent);
        foreach (var valid in new[] { false, true })
        {
            var response = Response(null, saml.Callback.AbsoluteUri, "mapped-saml@example.test", valid, mapped: true);
            var result = await service.CompleteAsync(new("saml", "", Convert.ToBase64String(Encoding.UTF8.GetBytes(response)), true), Ct);
            result.StatusCode.ShouldBe(valid ? 200 : 401);
        }
        directory.Resolutions.Last().Name.ShouldBe("Ada King");
    }
}

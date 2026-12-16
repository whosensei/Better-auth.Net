using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.WebUtilities;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class AdministrationTests
{
    private async Task<HttpRequestMessage> StartProvider(HttpClient client, string provider, string address)
    {
        var start = await Post(client, "social/start", new { provider, invitationToken = Latest });
        var uri = new Uri((await Body(start)).GetProperty("url").GetString()!);
        var query = QueryHelpers.ParseQuery(uri.Query);
        var code = string.Join("|", query["nonce"].ToString(), query["code_challenge"].ToString(), address, "ok");
        var callback = new HttpRequestMessage(HttpMethod.Post, "social/complete")
        {
            Content = JsonContent.Create(new { state = query["state"].ToString(), code })
        };
        callback.Headers.Add("Cookie", Cookie(start));
        return callback;
    }

    [Theory]
    [InlineData("google")]
    [InlineData("microsoft")]
    public async Task SocialOnlyInvitesRequireMatchingEmailAndLocalMfa(string provider)
    {
        using var admin = await CreateTenant();
        using var tenant = fixture.Client(slug);
        (await Post(admin, Target + "/settings", new { registrationMode = "invitation-only", allowPassword = false,
            requireMfa = true, allowTotp = true, googleEnabled = true, microsoftEnabled = true })).EnsureSuccessStatusCode();
        (await Post(admin, Invitations, new { email, isExternal = true, externalType = "invited" })).EnsureSuccessStatusCode();
        (await Accept(tenant, Latest)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        using var other = fixture.Client("two");
        (await Post(other, "social/start", new { provider, invitationToken = Latest })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        using var wrong = await StartProvider(tenant, provider, "another@example.test");
        (await tenant.SendAsync(wrong, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        using var match = await StartProvider(tenant, provider, email);
        var result = await tenant.SendAsync(match, Cancellation);
        result.Headers.Contains("Set-Cookie").ShouldBeFalse();
        var setup = await Body(result);
        setup.GetProperty("operation").GetString().ShouldBe("enroll");
        var users = await Body(await admin.GetAsync(Target + "/users", Cancellation));
        users.GetProperty("users")[0].GetProperty("externalType").GetString().ShouldBe("invited");
        var id = users.GetProperty("users")[0].GetProperty("id").GetGuid();
        (await Post(admin, Target + $"/users/{id}/suspend")).EnsureSuccessStatusCode();
        var secret = setup.GetProperty("secret").GetString()!;
        var code = new OtpNet.Totp(OtpNet.Base32Encoding.ToBytes(secret)).ComputeTotp(fixture.Now.UtcDateTime);
        (await Post(tenant, "two-factor/verify-totp", new { challenge = setup.GetProperty("challenge"), code }))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task RevokedInvitationCannotCompleteAnInFlightProviderLogin()
    {
        using var admin = await CreateTenant();
        using var tenant = fixture.Client(slug);
        var invite = await Body(await Post(admin, Invitations, new { email }));
        using var callback = await StartProvider(tenant, "google", email);
        var id = invite.GetProperty("id").GetGuid();
        (await Post(admin, $"{Invitations}/{id}/revoke")).EnsureSuccessStatusCode();
        (await tenant.SendAsync(callback, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Body(await admin.GetAsync(Target + "/users", Cancellation))).GetProperty("users").GetArrayLength().ShouldBe(0);
    }
}

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class CredentialTests
{
    [Fact]
    public async Task PasswordChangeRequiresCurrentCredentialsAndRevokesEverySessionAndPendingReset()
    {
        using var client = fixture.Client("one");
        using var second = fixture.Client("one");
        var change = new { currentPassword = Password, newPassword = Changed };
        (await Post(client, "change-password", change)).ShouldBe(HttpStatusCode.Unauthorized);
        await Register(client);
        using var login = await second.PostAsJsonAsync("sign-in/email", new { email, password = Password }, Cancellation);
        second.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        var token = await RequestReset(client);
        (await Post(client, "change-password", change with { currentPassword = "wrong" })).ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(client, "change-password", change with { newPassword = "short" })).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(client, "change-password", change)).ShouldBe(HttpStatusCode.OK);
        (await second.GetStringAsync("get-session", Cancellation)).ShouldBe("null");
        (await client.GetStringAsync("get-session", Cancellation)).ShouldBe("null");
        (await Post(client, "reset-password", new { token, newPassword = Password })).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(client, "sign-in/email", new { email, password = Changed })).ShouldBe(HttpStatusCode.OK);
    }
}

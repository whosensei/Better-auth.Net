using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class CredentialTests
{
    [Fact]
    public async Task AddressSwitchRequiresConfirmationAndIsTenantScoped()
    {
        using var one = fixture.Client("one");
        using var two = fixture.Client("two");
        await Register(one);
        var newEmail = "changed-" + email;
        var change = new { currentPassword = Password, newEmail };
        (await Post(two, "change-email", change)).ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(one, "change-email", change with { newEmail = email })).ShouldBe(HttpStatusCode.Conflict);
        (await Post(one, "change-email", change with { newEmail = "invalid" })).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(two, "sign-up/email", new { name = "Other", email = newEmail, password = Password }))
            .ShouldBe(HttpStatusCode.OK);
        (await Post(one, "change-email", change)).ShouldBe(HttpStatusCode.OK);
        var token = fixture.Inbox.Latest("one", newEmail, CredentialPurpose.ChangeEmail);
        (await one.GetStringAsync("get-session", Cancellation)).ShouldNotContain(newEmail);
        (await Post(two, "confirm-email-change", new { token })).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(one, "confirm-email-change", new { token })).ShouldBe(HttpStatusCode.OK);
        (await Post(one, "confirm-email-change", new { token })).ShouldBe(HttpStatusCode.BadRequest);
        (await one.GetStringAsync("get-session", Cancellation)).ShouldBe("null");
        (await Post(one, "sign-in/email", new { email, password = Password })).ShouldBe(HttpStatusCode.Unauthorized);
        using var login = await one.PostAsJsonAsync("sign-in/email", new { email = newEmail, password = Password }, Cancellation);
        var result = await login.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        result.GetProperty("user").GetProperty("emailVerified").GetBoolean().ShouldBeTrue();
    }


    [Fact]
    public async Task AddressClaimedBeforeConfirmationLeavesOriginalAccountIntact()
    {
        using var client = fixture.Client("one");
        using var other = fixture.Client("one");
        await Register(client);
        var newEmail = "taken-" + email;
        var request = new { newEmail, currentPassword = Password };
        (await Post(client, "change-email", request)).ShouldBe(HttpStatusCode.OK);
        var token = fixture.Inbox.Latest("one", newEmail, CredentialPurpose.ChangeEmail);
        var registration = new { email = newEmail, name = "Other", password = Changed };
        (await Post(other, "sign-up/email", registration)).ShouldBe(HttpStatusCode.OK);
        (await Post(client, "confirm-email-change", new { token })).ShouldBe(HttpStatusCode.BadRequest);
        var session = await client.GetFromJsonAsync<JsonElement>("get-session", Cancellation);
        session.GetProperty("user").GetProperty("email").GetString().ShouldBe(email);
        (await Post(other, "sign-in/email", registration)).ShouldBe(HttpStatusCode.OK);
    }
}

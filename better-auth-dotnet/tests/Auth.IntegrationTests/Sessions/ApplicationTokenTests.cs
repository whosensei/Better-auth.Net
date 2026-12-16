using System.Net;
using System.Net.Http.Json;
using Auth.Abstractions;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SessionTests
{
    [Theory]
    [InlineData("token")]
    [InlineData("refresh-token")]
    public async Task AmbiguousTokenRoutesAreUnmapped(string path)
    {
        using var client = fixture.Client("one");
        (await client.PostAsJsonAsync(path, new { }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ApplicationRotationRejectsProviderFieldsAndReplay()
    {
        using var client = fixture.Client("one");
        await SignIn(client, true);
        var issued = await client.PostAsync("application-tokens/exchange", null, Cancellation);
        var pair = (await issued.Content.ReadFromJsonAsync<TokenPair>(Cancellation)).ShouldNotBeNull();
        var request = new RefreshTokenRequest(pair.RefreshToken);
        (await client.PostAsJsonAsync("application-tokens/refresh",
            new { providerId = "google", pair.RefreshToken }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await client.PostAsJsonAsync("application-tokens/refresh", request, Cancellation)).EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync("application-tokens/refresh", request, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}

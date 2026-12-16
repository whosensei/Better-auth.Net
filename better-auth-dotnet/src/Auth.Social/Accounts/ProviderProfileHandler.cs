using System.Net.Http.Json;
using System.Text.Json;

namespace Auth.Social;

internal sealed class ProviderProfileHandler(ProviderTokenHandler tokens, IHttpClientFactory clients)
{
    internal async Task<AuthResult<ProviderProfile>> HandleAsync(ProviderTokenRequest request, IPluginClient client)
    {
        var result = await tokens.ResolveAsync(request, client, false);
        if (result.Value is not { } account) return new(result.StatusCode, null, result.ErrorCode);
        var provider = account.Provider;
        var endpoint = provider.Name switch
        {
            "google" => "https://openidconnect.googleapis.com/v1/userinfo",
            "microsoft" => "https://graph.microsoft.com/oidc/userinfo",
            _ => throw new InvalidOperationException("Missing provider UserInfo endpoint.")
        };
        using var http = clients.CreateClient(SocialExtensions.HttpClientName);
        http.MaxResponseContentBufferSize = 65536;
        using var message = new HttpRequestMessage(HttpMethod.Get, endpoint);
        try
        {
            message.Headers.Authorization = new("Bearer", account.Token.AccessToken);
            using var response = await http.SendAsync(message, client.Cancellation);
            response.EnsureSuccessStatusCode();
            var body = await response.Content.ReadFromJsonAsync<JsonElement>(client.Cancellation);
            string? Field(string key) => body.TryGetProperty(key, out var field) &&
                field.ValueKind == JsonValueKind.String ? field.GetString() : null;
            if (body.ValueKind != JsonValueKind.Object || Field("sub") is not { } subject ||
                OpaqueToken.Hash(provider.Issuer + "\n" + subject) != account.SubjectHash)
                return new(502, null, "PROVIDER_IDENTITY_MISMATCH");
            var verified = body.TryGetProperty("email_verified", out var value) && value.ValueKind == JsonValueKind.True;
            return new(200, new(account.Id, provider.Name, Field("name"), Field("email"), verified, Field("picture")));
        }
        catch (Exception error) when (!client.Cancellation.IsCancellationRequested &&
            error is HttpRequestException or JsonException or TaskCanceledException or NotSupportedException or FormatException)
        {
            return new(502, null, "PROVIDER_PROFILE_FAILED");
        }
    }
}

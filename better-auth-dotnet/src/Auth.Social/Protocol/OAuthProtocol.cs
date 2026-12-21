using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;

namespace Auth.Social;

internal sealed class OAuthProtocol(IHttpClientFactory clients, IMemoryCache cache, IPluginTenant tenant)
{
    private static readonly HashSet<string> Protected = new(StringComparer.OrdinalIgnoreCase)
    {
        "client_id", "client_secret", "redirect_uri", "response_type", "response_mode", "scope", "state", "nonce",
        "code_challenge", "code_challenge_method", "code_verifier", "grant_type", "code", "refresh_token",
        "client_assertion", "client_assertion_type", "request", "request_uri", "id_token", "access_token"
    };

    internal static bool Reserved(string key) => string.IsNullOrWhiteSpace(key) || Protected.Contains(key);
    internal static bool TransportFailure(Exception error) => error is HttpRequestException or JsonException
        or TaskCanceledException or ArgumentException or FormatException or NotSupportedException;

    internal async Task<Provider> ResolveAsync(Provider provider, CancellationToken ct)
    {
        if (provider.Generic is not { OpenIdConnect: true } config) return provider;
        if (config.Discovery == null && provider.Authorize != "" && provider.Token != "" && (provider.Keys != "" || config.HmacBytes > 0))
            return provider;
        var discovery = config.Discovery ?? new Uri(provider.Issuer.TrimEnd('/') + "/.well-known/openid-configuration");
        var metadata = await cache.GetOrCreateAsync(("Auth.Social.Metadata", tenant.Id, provider.ConfigurationHash), async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5);
            using var http = clients.CreateClient(SocialExtensions.HttpClientName);
            using var request = new HttpRequestMessage(HttpMethod.Get, discovery);
            if (config.DiscoveryHeaders != null)
                foreach (var header in config.DiscoveryHeaders) request.Headers.Add(header.Key, header.Value);
            using var response = await http.SendAsync(request, ct);
            response.EnsureSuccessStatusCode();
            var document = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
            if (Field(document, "issuer") != provider.Issuer) throw new JsonException();
            if (document.TryGetProperty("code_challenge_methods_supported", out var methods) &&
                (methods.ValueKind != JsonValueKind.Array || !methods.EnumerateArray().Any(m => m.ValueKind == JsonValueKind.String && m.ValueEquals("S256"))))
                throw new JsonException();
            return document;
        });
        string? Endpoint(string name, bool required = true)
        {
            if (Field(metadata, name) is not { } value)
                return required ? throw new JsonException() : null;
            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != "https" ||
                uri.UserInfo != "" || uri.Fragment != "" || uri.Query != "" ||
                !config.DiscoveryOrigins.Append(config.Issuer).Any(origin =>
                    origin.GetLeftPart(UriPartial.Authority) == uri.GetLeftPart(UriPartial.Authority)))
                throw new JsonException();
            return uri.AbsoluteUri;
        }
        return provider with
        {
            Authorize = config.Authorization?.AbsoluteUri ?? Endpoint("authorization_endpoint")!,
            Token = config.Token?.AbsoluteUri ?? Endpoint("token_endpoint")!,
            Keys = config.HmacBytes > 0 ? "" : config.Jwks?.AbsoluteUri ?? Endpoint("jwks_uri")!,
            ProfileEndpoint = provider.ProfileEndpoint ?? Endpoint("userinfo_endpoint", false),
            LogoutEndpoint = provider.LogoutEndpoint ?? Endpoint("end_session_endpoint", false)
        };
    }

    internal static async Task<JsonElement?> ExchangeAsync(HttpClient client, Provider provider,
        Dictionary<string, string> parameters, CancellationToken ct)
    {
        var config = provider.Generic;
        var refresh = parameters["grant_type"] == "refresh_token";
        if (config?.TokenParameters?.Invoke(refresh) is { } extra)
            foreach (var pair in extra)
                if (!Reserved(pair.Key)) parameters.TryAdd(pair.Key, pair.Value);
        using var message = new HttpRequestMessage(HttpMethod.Post, provider.Token);
        if (config?.BasicAuthentication == true)
        {
            var id = WebUtility.UrlEncode(parameters["client_id"]);
            var secret = WebUtility.UrlEncode(parameters["client_secret"]);
            parameters.Remove("client_id");
            parameters.Remove("client_secret");
            message.Headers.Authorization = new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(id + ":" + secret)));
        }
        if (config?.TokenHeaders != null)
            foreach (var header in config.TokenHeaders) message.Headers.Add(header.Key, header.Value);
        message.Content = new FormUrlEncodedContent(parameters);
        if (config?.Exchange != null) return await config.Exchange(message, ct);
        using var response = await client.SendAsync(message, ct);
        if (response.StatusCode == HttpStatusCode.BadRequest || !refresh && !response.IsSuccessStatusCode) return null;
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(ct);
    }

    internal static string? Field(JsonElement body, string key) =>
        body.ValueKind == JsonValueKind.Object && body.TryGetProperty(key, out var value)
            ? value.ValueKind switch
            {
                JsonValueKind.String => value.GetString(),
                JsonValueKind.Number when value.TryGetInt64(out _) => value.GetRawText(),
                _ => null
            } : null;

    internal static async Task<OAuthProfile> MapAsync(Provider provider, JsonElement body, CancellationToken ct)
    {
        var config = provider.Generic!;
        if (body.ValueKind != JsonValueKind.Object) throw new JsonException();
        if (config.MapProfile != null) return await config.MapProfile(body, ct);
        var id = config.OpenIdConnect ? Field(body, "sub") : Field(body, "id") ?? Field(body, "sub");
        return new(id, Field(body, "email"), Field(body, "name"),
            body.TryGetProperty("email_verified", out var flag) && flag.ValueKind == JsonValueKind.True, Field(body, "picture"));
    }

    internal static async Task<OAuthProfile> ProfileAsync(HttpClient http, Provider provider, string access, CancellationToken ct)
    {
        var config = provider.Generic!;
        JsonElement body;
        if (config.GetUserInfo != null) body = await config.GetUserInfo(access, ct);
        else
        {
            if (provider.ProfileEndpoint == null) throw new JsonException();
            using var request = new HttpRequestMessage(HttpMethod.Get, provider.ProfileEndpoint);
            request.Headers.Authorization = new(config.UserInfoScheme, access);
            using var response = await http.SendAsync(request, ct);
            response.EnsureSuccessStatusCode();
            body = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        }
        var profile = await MapAsync(provider, body, ct);
        if (config.OpenIdConnect)
        {
            var subject = Field(body, "sub");
            if (string.IsNullOrWhiteSpace(subject) || profile.Subject != null && profile.Subject != subject)
                throw new JsonException();
            profile = profile with { Subject = subject };
        }
        return profile;
    }

    internal static SocialIdentity? Identity(Provider provider, OAuthProfile profile)
    {
        if (string.IsNullOrWhiteSpace(profile.Subject) || profile.Subject.Length > 255) return null;
        var hash = OpaqueToken.Hash(provider.Issuer + "\n" + provider.Credentials.ClientId + "\n" + profile.Subject);
        return new(hash, AccountEmail.Normalize(profile.Email), profile.Name is { Length: <= 200 } ? profile.Name : null,
            provider.Generic!.TrustVerifiedEmail && profile.Verified);
    }
}

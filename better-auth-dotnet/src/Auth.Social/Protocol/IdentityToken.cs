using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Social;

internal sealed record SocialIdentity(string SubjectHash, string? Email, string? Name, bool Verified, OAuthGrant? Grant = null);

internal sealed class IdentityToken(IMemoryCache cache, IPluginTenant tenant)
{
    internal async Task<SocialIdentity?> ValidateAsync(HttpClient client, Provider provider, string token,
        string? nonce, CancellationToken cancellation)
    {
        // Cache only public signing keys, scoped by the pinned provider key endpoint.
        var algorithm = provider.Generic?.IdTokenAlgorithm ?? SecurityAlgorithms.RsaSha256;
        IEnumerable<SecurityKey>? keys;
        if (provider.Generic?.HmacBytes > 0)
            keys = [new SymmetricSecurityKey(System.Text.Encoding.UTF8.GetBytes(provider.Credentials.Secret))];
        else
        {
            keys = await cache.GetOrCreateAsync(("Auth.Social", tenant.Id, provider.ConfigurationHash, provider.Keys), async entry =>
            {
                entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5);
                using var request = new HttpRequestMessage(HttpMethod.Get, provider.Keys);
                if (provider.Generic is { DiscoveryHeaders: { } headers } config &&
                    request.RequestUri!.GetLeftPart(UriPartial.Authority) ==
                    (config.Discovery ?? config.Issuer).GetLeftPart(UriPartial.Authority))
                    foreach (var header in headers) request.Headers.Add(header.Key, header.Value);
                using var response = await client.SendAsync(request, cancellation);
                response.EnsureSuccessStatusCode();
                var json = await response.Content.ReadAsStringAsync(cancellation);
                return new JsonWebKeySet(json).GetSigningKeys();
            });
        }
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuers = provider.Name == "google" ? [provider.Issuer, "accounts.google.com"] : [provider.Issuer],
            ValidAudience = provider.Credentials.ClientId, IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateIssuerSigningKey = true, IssuerSigningKeys = keys, ValidAlgorithms = [algorithm],
            RequireSignedTokens = true, RequireExpirationTime = true, ValidateLifetime = true,
            ValidateIssuer = true, ValidateAudience = true, ClockSkew = TimeSpan.FromSeconds(30)
        });
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
            return null;

        string? Claim(string key) => jwt.TryGetPayloadValue<string>(key, out var value) ? value : null;
        if ((nonce != null && Claim("nonce") != nonce) || string.IsNullOrWhiteSpace(jwt.Subject) || jwt.Subject.Length > 255 ||
            jwt.Audiences.Count() != 1 || Claim("azp") is { } party && party != provider.Credentials.ClientId)
            return null;
        if (provider.Name == "microsoft" &&
            (!Guid.TryParse(Claim("tid"), out var directory) || directory != provider.Policy.MicrosoftDirectoryId))
            return null;

        if (provider.Generic is { } generic)
        {
            if (!generic.OpenIdConnect) return null;
            var claims = JsonSerializer.Deserialize<JsonElement>(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
            var profile = generic.FetchUserInfo && nonce != null && !generic.AllowDirectIdToken
                ? new OAuthProfile(jwt.Subject, null, null)
                : await OAuthProtocol.MapAsync(provider, claims, cancellation);
            if (profile.Subject != null && profile.Subject != jwt.Subject) return null;
            return OAuthProtocol.Identity(provider, profile with { Subject = jwt.Subject });
        }
        var subject = OpaqueToken.Hash(provider.Issuer + "\n" + jwt.Subject);
        var email = AccountEmail.Normalize(Claim("email"));
        var hosted = email?.EndsWith("@gmail.com", StringComparison.Ordinal) == true ||
            !string.IsNullOrWhiteSpace(Claim("hd"));
        var verified = provider.Name == "google" && hosted &&
            jwt.TryGetPayloadValue<bool>("email_verified", out var value) && value;
        var name = Claim("name") is { Length: <= 200 } displayName ? displayName : null;
        return new SocialIdentity(subject, email, name, verified);
    }
}

using Microsoft.Extensions.Caching.Memory;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Social;

internal sealed record SocialIdentity(string SubjectHash, string? Email, string? Name, bool Verified, OAuthGrant? Grant = null);

internal sealed class IdentityToken(IMemoryCache cache)
{
    internal async Task<SocialIdentity?> ValidateAsync(HttpClient client, Provider provider, string token,
        string? nonce, CancellationToken cancellation)
    {
        // Cache only public signing keys, scoped by the pinned provider key endpoint.
        var keys = await cache.GetOrCreateAsync(("Auth.Social", provider.Keys), async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5);
            var json = await client.GetStringAsync(provider.Keys, cancellation);
            return new JsonWebKeySet(json).GetSigningKeys();
        });
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuers = provider.Name == "google" ? [provider.Issuer, "accounts.google.com"] : [provider.Issuer],
            ValidAudience = provider.Credentials.ClientId, IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateIssuerSigningKey = true, IssuerSigningKeys = keys, ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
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

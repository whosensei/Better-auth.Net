using Auth.Core.Sessions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Jwt;

internal sealed class JwtCodec(string issuer, string audience, byte[] key) : IAccessTokenCodec
{
    private readonly SymmetricSecurityKey signingKey = new(key);
    private readonly JsonWebTokenHandler handler = new() { MapInboundClaims = false, MaximumTokenSizeInBytes = 4096 };

    public string Issue(AccessTokenSubject subject, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            TokenType = "at+jwt",
            IssuedAt = issuedAt.UtcDateTime,
            NotBefore = issuedAt.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = subject.UserId.ToString(),
                ["sid"] = subject.SessionId.ToString(),
                ["tenant_id"] = subject.TenantId.ToString(),
                ["jti"] = Guid.NewGuid().ToString()
            }
        });
    }

    public async Task<AccessTokenSubject?> ValidateAsync(string token, Guid tenantId, DateTimeOffset now)
    {
        if (token.Length > handler.MaximumTokenSizeInBytes || !handler.CanReadToken(token))
            return null;

        var validation = await handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidAudience = audience,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidTypes = ["at+jwt"],
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            IssuerSigningKey = signingKey,
            ValidateIssuerSigningKey = true,
            LifetimeValidator = (start, end, _, _) =>
                start.HasValue && start.Value <= now.UtcDateTime && end.HasValue && end.Value > now.UtcDateTime
        });

        if (!validation.IsValid)
            return null;
        var claims = validation.ClaimsIdentity;
        if (claims.FindFirst("tenant_id")?.Value != tenantId.ToString()
            || !Guid.TryParse(claims.FindFirst("sid")?.Value, out var sessionId)
            || !Guid.TryParse(claims.FindFirst("sub")?.Value, out var userId))
            return null;

        return new AccessTokenSubject(tenantId, userId, sessionId);
    }
}

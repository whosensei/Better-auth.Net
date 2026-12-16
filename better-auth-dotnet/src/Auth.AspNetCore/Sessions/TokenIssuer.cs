using Auth.Core.Sessions;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class TokenIssuer(AuthDb db, TimeProvider clock, TenantSessionPolicy policy)
{
    internal async Task<AuthResult<TokenPair>> IssueAsync(Session session, IAccessTokenCodec codec,
        bool renew, CancellationToken cancellation)
    {
        var now = clock.GetUtcNow();
        var limits = policy.Current;
        var expires = renew ? limits.Renew(session.CreatedAt, session.ExpiresAt, now) : session.ExpiresAt;
        if (expires == null || expires.Value.ToUnixTimeSeconds() <= now.ToUnixTimeSeconds())
            return new(401, null);

        var accessExpiry = now.Add(limits.AccessTokenLifetime);
        if (accessExpiry > expires.Value)
            accessExpiry = expires.Value;

        var subject = new AccessTokenSubject(session.TenantId, session.UserId, session.Id);
        var accessToken = codec.Issue(subject, now, accessExpiry);
        var refreshToken = OpaqueToken.Generate();
        var hash = OpaqueToken.Hash(refreshToken);

        // Only one caller may replace this exact generation of the refresh token.
        var updated = await db.Sessions.Where(s => s.Id == session.Id &&
                s.RefreshTokenHash == session.RefreshTokenHash && s.ExpiresAt == session.ExpiresAt)
            .ExecuteUpdateAsync(set => set
                .SetProperty(s => s.RefreshTokenHash, hash)
                .SetProperty(s => s.LastSeenAt, now)
                .SetProperty(s => s.ExpiresAt, expires.Value), cancellation);
        if (updated == 0)
            return new(401, null);

        return new(200, new TokenPair("Bearer", accessToken, refreshToken,
            DateTimeOffset.FromUnixTimeSeconds(accessExpiry.ToUnixTimeSeconds()), expires.Value));
    }
}

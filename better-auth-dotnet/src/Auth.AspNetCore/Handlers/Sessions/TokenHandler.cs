using Auth.Core.Sessions;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class TokenHandler(
    SessionReader reader, AuditSubject audit,
    IEnumerable<IAccessTokenCodec> codecs,
    TokenIssuer issuer)
{
    internal async Task<AuthResult<TokenPair>> ExchangeAsync(OperationContext client)
    {
        // A short-lived bearer must never be exchanged for a long-lived refresh credential.
        if ((client.Authorization != null))
            return new(401, null);

        var session = await reader.CurrentAsync(client);
        if (session == null)
            return new(401, null);
        if (codecs.SingleOrDefault() is not { } codec) return new(503, null);
        return await issuer.IssueAsync(session, codec, rotate: false, client.Cancellation);
    }

    internal async Task<AuthResult<TokenPair>> RefreshAsync(RefreshTokenRequest input, CancellationToken cancellation)
    {
        if (input.RefreshToken is not { Length: OpaqueToken.Length })
            return new(401, null);

        var hash = OpaqueToken.Hash(input.RefreshToken);
        var session = await reader.Active().SingleOrDefaultAsync(s => s.RefreshTokenHash == hash, cancellation);
        if (session == null)
            return new(401, null);
        if (codecs.SingleOrDefault() is not { } codec) return new(503, null);
        audit.UserId = session.UserId;
        audit.ResourceId = session.Id;
        return await issuer.IssueAsync(session, codec, rotate: true, cancellation, input.RenewSession);
    }
}

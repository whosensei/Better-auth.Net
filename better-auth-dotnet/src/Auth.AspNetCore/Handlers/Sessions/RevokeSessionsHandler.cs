using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class RevokeSessionsHandler(
    AuthDb db,
    SessionReader reader)
{
    internal Task<AuthResult<Confirmation>> OneAsync(RevokeSessionRequest request, OperationContext client) => RevokeAsync(client, db, reader, request.SessionId);

    internal Task<AuthResult<Confirmation>> OthersAsync(OperationContext client) =>
        RevokeAsync(client, db, reader, keepCurrent: true);

    internal Task<AuthResult<Confirmation>> AllAsync(OperationContext client) =>
        RevokeAsync(client, db, reader);

    private static async Task<AuthResult<Confirmation>> RevokeAsync(OperationContext client, AuthDb db, SessionReader reader,
        Guid? sessionId = null, bool keepCurrent = false)
    {
        var current = await reader.CurrentAsync(client);
        if (current == null)
            return new(401, null);

        var targets = db.Sessions.Where(s => s.UserId == current.UserId);
        if (sessionId.HasValue)
            targets = targets.Where(s => s.Id == sessionId.Value);
        if (keepCurrent)
            targets = targets.Where(s => s.Id != current.Id);

        await using var transaction = await db.Database.BeginTransactionAsync(client.Cancellation);
        if (sessionId == null)
        {
            var nextVersion = Guid.NewGuid();
            await db.Users.Where(u => u.Id == current.UserId)
                .ExecuteUpdateAsync(set => set.SetProperty(u => u.DeviceTrustVersion, nextVersion), client.Cancellation);
        }
        await targets.ExecuteDeleteAsync(client.Cancellation);
        await transaction.CommitAsync(client.Cancellation);
        if (!keepCurrent && (sessionId == null || sessionId == current.Id)
            && client.Authorization == null)
            SessionCookie.Clear(client);

        return new(200, new Confirmation());
    }
}

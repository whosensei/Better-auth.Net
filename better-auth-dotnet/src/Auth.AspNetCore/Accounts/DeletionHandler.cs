using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Auth.AspNetCore;

internal sealed class DeletionHandler(AuthDb db, SessionReader sessions, TimeProvider clock,
    AccountConfirmation confirmation, IEnumerable<CredentialTokenIssuer> issuers, IOptions<AccountOptions> options)
{
    private bool Enabled => options.Value.AllowDeletion(db.Current!.Id, db.Current.Slug);

    internal async Task<AuthResult<Confirmation>> RequestAsync(DeleteAccountRequest input, OperationContext client)
    {
        if (!Enabled) return new(403, null, "DELETION_DISABLED");
        if (issuers.LastOrDefault() is not { } issuer) return new(503, null);
        var (owner, error) = await confirmation.ConfirmOwnerAsync(client, input.CurrentPassword);
        if (owner == null) return error!.As<Confirmation>();
        var sent = await issuer.SendAsync(owner, CredentialPurpose.DeleteAccount, owner.Email, client.Cancellation);
        return sent ? new(200, new Confirmation()) : new(503, null);
    }

    internal async Task<AuthResult<Confirmation>> ConfirmAsync(ConfirmEmailRequest input, OperationContext client)
    {
        if (!Enabled) return new(403, null, "DELETION_DISABLED");
        if (client.Authorization != null || await sessions.CurrentAsync(client) is not { } session)
            return new(401, null);
        if (input.Token is not { Length: OpaqueToken.Length }) return new(400, null);
        var hash = OpaqueToken.Hash(input.Token);
        var now = clock.GetUtcNow();
        var ct = client.Cancellation;
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        // Claim the latest code once. A concurrent replacement or redemption loses this predicate.
        var claimed = await db.CredentialTokens.Where(t => t.UserId == session.UserId &&
            t.Purpose == CredentialPurpose.DeleteAccount && t.TokenHash == hash && t.ExpiresAt > now &&
            t.CredentialVersion == session.CredentialVersion && t.Recipient == session.User.Email)
            .ExecuteDeleteAsync(ct);
        if (claimed != 1) return new(400, null);
        var deleted = await db.Users.Where(u => u.Id == session.UserId && !(u.SuspendedUntil > clock.GetUtcNow()) &&
            u.CredentialVersion == session.CredentialVersion && u.EmailVerified)
            .ExecuteDeleteAsync(ct);
        if (deleted != 1) return new(409, null);
        await transaction.CommitAsync(ct);
        SessionCookie.Clear(client);
        return new(200, new Confirmation());
    }
}

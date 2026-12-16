using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class EmailProofStore(AuthDb db, TimeProvider clock) : IEmailProofStore
{
    private DbSet<EmailProof> Proofs => db.Set<EmailProof>();

    private Task<EmailProof?> LockAsync(string email, string kind, CancellationToken ct) =>
        Proofs.FromSql($"""
            SELECT * FROM auth.EmailProofs WITH (UPDLOCK, HOLDLOCK)
            WHERE TenantId = {db.Current!.Id} AND Kind = {kind} AND Email = {email}
            """).SingleOrDefaultAsync(ct);

    public async Task<bool> IssueAsync(EmailTicket ticket, TimeSpan cooldown, CancellationToken cancellation)
    {
        var now = clock.GetUtcNow();
        await Proofs.Where(x => x.ExpiresAt <= now).ExecuteDeleteAsync(cancellation);
        await using var tx = await db.Database.BeginTransactionAsync(cancellation);
        var row = await LockAsync(ticket.Email, ticket.Kind, cancellation);
        if (row != null && row.IssuedAt.Add(cooldown) > now) return false;
        if (row == null)
        {
            row = new EmailProof { TenantId = db.Current!.Id, Email = ticket.Email, Kind = ticket.Kind,
                ProtectedCode = ticket.ProtectedCode };
            Proofs.Add(row);
        }
        row.ProtectedCode = ticket.ProtectedCode;
        row.OwnerId = ticket.OwnerId;
        row.CredentialVersion = ticket.Version;
        row.IssuedAt = ticket.IssuedAt;
        row.ExpiresAt = ticket.ExpiresAt;
        row.Failures = 0;
        await db.SaveChangesAsync(cancellation);
        await tx.CommitAsync(cancellation);
        return true;
    }

    public async Task<EmailTicket?> RedeemAsync(string email, string kind, Func<EmailTicket,bool> matches,
        int limit, CancellationToken cancellation)
    {
        await using var tx = await db.Database.BeginTransactionAsync(cancellation);
        var row = await LockAsync(email, kind, cancellation);
        if (row == null || row.ExpiresAt <= clock.GetUtcNow()) return null;
        var ticket = new EmailTicket(row.Email, kind, row.ProtectedCode, row.OwnerId, row.CredentialVersion,
            row.IssuedAt, row.ExpiresAt);
        var valid = matches(ticket);
        if (valid || ++row.Failures >= limit) Proofs.Remove(row);
        await db.SaveChangesAsync(cancellation);
        await tx.CommitAsync(cancellation);
        return valid ? ticket : null;
    }

    public Task CancelAsync(EmailTicket ticket, CancellationToken cancellation) =>
        Proofs.Where(x => x.Kind == ticket.Kind && x.Email == ticket.Email && x.ProtectedCode == ticket.ProtectedCode)
            .ExecuteDeleteAsync(cancellation);
}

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
        var valid = row.Failures >= 0 && row.Failures < limit && matches(ticket);
        if (valid || row.Failures < 0 || row.Failures >= limit - 1) Proofs.Remove(row);
        else row.Failures++;
        await db.SaveChangesAsync(cancellation);
        await tx.CommitAsync(cancellation);
        return valid ? ticket : null;
    }

    public async Task<EmailTicket?> RedeemExternalAsync(string recipient, string kind, Func<EmailTicket, Task<bool>> verify,
        int limit, CancellationToken cancellation)
    {
        // Account for the attempt before calling out. Never hold a SQL lock across provider I/O.
        var row = await Proofs.AsNoTracking().SingleOrDefaultAsync(x => x.Email == recipient && x.Kind == kind, cancellation);
        if (row == null) return null;
        var current = Proofs.Where(x => x.Email == recipient && x.Kind == kind && x.ProtectedCode == row.ProtectedCode);
        var now = clock.GetUtcNow();
        if (await current.Where(x => x.ExpiresAt > now && x.Failures >= 0 && x.Failures < limit)
                .ExecuteUpdateAsync(set => set.SetProperty(x => x.Failures, x => x.Failures + 1), cancellation) != 1)
            return null;
        var ticket = new EmailTicket(recipient, kind, row.ProtectedCode, row.OwnerId, row.CredentialVersion,
            row.IssuedAt, row.ExpiresAt);
        if (!await verify(ticket)) return null;
        now = clock.GetUtcNow();
        return await current.Where(x => x.ExpiresAt > now).ExecuteDeleteAsync(cancellation) == 1 ? ticket : null;
    }

    public Task CancelAsync(EmailTicket ticket, CancellationToken cancellation) =>
        Proofs.Where(x => x.Kind == ticket.Kind && x.Email == ticket.Email && x.ProtectedCode == ticket.ProtectedCode)
            .ExecuteDeleteAsync(cancellation);
}

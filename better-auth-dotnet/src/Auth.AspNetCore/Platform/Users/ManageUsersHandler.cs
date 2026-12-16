using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class ManageUsersHandler(AuthDb db, TimeProvider clock, AuditSubject audit)
{
    internal Task<AuthResult<UserStatus>> SuspendAsync(Guid id, SuspensionRequest input, CancellationToken ct) =>
        UpdateAsync(id, input, false, ct);

    internal Task<AuthResult<UserStatus>> ReactivateAsync(Guid id, CancellationToken ct) =>
        UpdateAsync(id, null, true, ct);

    internal Task<AuthResult<UserStatus>> RevokeAsync(Guid id, CancellationToken ct) =>
        UpdateAsync(id, null, false, ct);

    private async Task<AuthResult<UserStatus>> UpdateAsync(Guid id, SuspensionRequest? input, bool reactivate, CancellationToken ct)
    {
        if (input?.Reason?.Length > 500 || input?.DurationSeconds is <= 0 ||
            input?.DurationSeconds != null && string.IsNullOrWhiteSpace(input.Reason)) return new(400, null);
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id, ct);
        if (user == null) return new(404, null);
        var now = clock.GetUtcNow();
        if (reactivate && !(user.SuspendedUntil > now)) return new(200, new(id, false, 0));
        if (reactivate || input != null)
        {
            user.SuspendedUntil = reactivate ? null :
                input!.DurationSeconds is int seconds ? now.AddSeconds(seconds) : DateTimeOffset.MaxValue;
            user.SuspensionReason = input?.Reason?.Trim();
            if (input != null) audit.Details = input.DurationSeconds == null
                ? "Indefinite suspension" : $"Suspended until {user.SuspendedUntil:O}";
        }
        user.CredentialVersion = Guid.NewGuid();
        user.DeviceTrustVersion = Guid.NewGuid();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        try
        {
            await db.SaveChangesAsync(ct);
            var revoked = await db.Sessions.Where(s => s.UserId == id).ExecuteDeleteAsync(ct);
            await transaction.CommitAsync(ct);
            return new(200, new(id, user.SuspendedUntil > now, revoked));
        }
        catch (DbUpdateConcurrencyException) { return new(409, null); }
    }
}

using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class FactorStore(AuthDb db) : IFactorStore
{
    public async Task<FactorState?> FindAsync(Guid userId, CancellationToken cancellation) =>
        Snapshot(await db.TwoFactorStates.Include(s => s.User).SingleOrDefaultAsync(s => s.UserId == userId, cancellation));

    public async Task<FactorState?> LockChallengeAsync(string hash, CancellationToken cancellation) =>
        SnapshotWithIndex(await db.LockChallengeAsync(hash, cancellation));

    private FactorState? SnapshotWithIndex(TwoFactorState? row)
    {
        db.UsernameRememberMe = row?.UsernameRememberMe;
        db.UsernameCallback = row?.UsernameCallback;
        db.SamlIndexHash = row?.SamlIndexHash;
        return Snapshot(row);
    }

    private static FactorState? Snapshot(TwoFactorState? row) => row == null ? null : new(ProfileMapping.Snapshot(row.User))
    {
        ProtectedSecret = row.ProtectedSecret,
        LastAcceptedStep = row.LastAcceptedStep,
        SourceSessionId = row.SourceSessionId,
        ChallengeFailures = row.ChallengeFailures,
        ProtectedRecoveryCodes = row.ProtectedRecoveryCodes.ToArray(),
        RecoveryHashes = row.RecoveryHashes.ToArray(),
        ChallengeHash = row.ChallengeHash,
        SocialProvider = row.SocialProvider,
        Operation = row.Operation,
        CredentialVersion = row.CredentialVersion,
        ExpiresAt = row.ExpiresAt,
        ProtectedEmailCode = row.ProtectedEmailCode,
        LastSentAt = row.LastSentAt,
        FailedAttempts = row.FailedAttempts,
        LockedUntil = row.LockedUntil,
    };

    public async Task<bool> SaveAsync(FactorState state, CancellationToken cancellation, bool? enrollment = null)
    {
        if (state.TenantId != db.Current!.Id) throw new InvalidOperationException("Factor owner outside tenant.");
        // The tracked original carries the rowversion. A racing first insert hits the unique key.
        var row = db.TwoFactorStates.Local.SingleOrDefault(x => x.UserId == state.UserId);
        if (row == null)
        {
            row = new TwoFactorState { TenantId = state.TenantId, UserId = state.UserId };
            db.TwoFactorStates.Add(row);
        }
        if (row.ChallengeHash != state.ChallengeHash)
        {
            row.UsernameRememberMe = state.ChallengeHash == null ? null : db.UsernameRememberMe;
            row.UsernameCallback = state.ChallengeHash == null ? null : db.UsernameCallback;
            row.SamlIndexHash = state.SourceSessionId is { } source
                ? await db.Sessions.Where(s => s.Id == source && s.UserId == state.UserId)
                    .Select(s => s.SamlIndexHash).SingleOrDefaultAsync(cancellation)
                : db.SamlIndexHash;
        }
        db.Entry(row).CurrentValues.SetValues(state);
        if (enrollment.HasValue)
        {
            row.User.TwoFactorEnabled = enrollment.Value;
            row.User.CredentialVersion = Guid.NewGuid();
        }
        try
        {
            await db.SaveChangesAsync(cancellation);
            return true;
        }
        catch (DbUpdateException error) when (error is DbUpdateConcurrencyException || error.IsUniqueConflict())
        {
            return false;
        }
    }

    public Task CancelDeliveryAsync(FactorState state, CancellationToken cancellation) =>
        db.TwoFactorStates.Where(s => s.ChallengeHash == state.ChallengeHash && s.UserId == state.UserId &&
            s.ProtectedEmailCode == state.ProtectedEmailCode)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.ProtectedEmailCode, (string?)null)
                .SetProperty(s => s.LastSentAt, (DateTimeOffset?)null), cancellation);

    public Task ForgetDevicesAsync(Guid userId, CancellationToken cancellation)
    {
        var version = Guid.NewGuid();
        return db.Users.Where(u => u.Id == userId)
            .ExecuteUpdateAsync(set => set.SetProperty(u => u.DeviceTrustVersion, version), cancellation);
    }
}

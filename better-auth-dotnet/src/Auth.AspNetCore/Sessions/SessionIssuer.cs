using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class SessionIssuer(AuthDb db, TimeProvider clock, TenantSessionPolicy policy,
    IEnumerable<ITwoFactorGate> gates, IEnumerable<IDirectorySignInPolicy> directories, MultiSession? device = null)
{
    internal bool RequiresVerifiedEmail => gates.Any(gate => gate.RequiresVerifiedEmail);

    internal async Task<AuthResult<SignInOutcome>> StartAsync(User user, OperationContext client, string? socialProvider = null,
        bool requireFactor = false)
    {
        client.Audit.UserId = user.Id;
        if (user.SuspendedUntil > clock.GetUtcNow()) return new(401, null);
        requireFactor |= db.Current!.RequireMfa == true;
        var gate = gates.SingleOrDefault();
        if ((user.TwoFactorEnabled || requireFactor) && gate == null)
            return new(403, null);

        if (requireFactor || user.TwoFactorEnabled || gate?.Required == true)
        {
            if (!await AssignedAsync(user.Id, DirectoryFor(socialProvider), client.Cancellation)) return new(403, null);
            var challenge = await gate!.ChallengeAsync(ProfileMapping.Snapshot(user), client, socialProvider);
            if (challenge != null)
                return challenge;
        }

        return await CompleteAsync(user, client, user.TwoFactorEnabled, socialProvider: socialProvider);
    }

    private string? DirectoryFor(string? provider) => provider == null ? null :
        directories.Select(d => d.DirectoryFor(provider)).SingleOrDefault(id => id != null);

    private async Task<bool> AssignedAsync(Guid userId, string? directory, CancellationToken ct)
    {
        var sources = db.Set<DirectoryUser>().Where(u => u.UserId == userId);
        return directory == null ? !await sources.AnyAsync(ct) :
            await db.ActiveAssignments.AnyAsync(u => u.UserId == userId && u.Directory == directory, ct);
    }

    internal async Task<AuthResult<SignInOutcome>> CompleteAsync(User user, OperationContext client, bool verified,
        string[]? recoveryCodes = null, string? socialProvider = null)
    {
        var directory = DirectoryFor(socialProvider);
        if (!await AssignedAsync(user.Id, directory, client.Cancellation)) return new(403, null);
        var token = OpaqueToken.Generate();
        var now = clock.GetUtcNow();
        var expires = now.Add(policy.Current.Lifetime);
        var agent = client.UserAgent;
        var session = new Session
        {
            Directory = directory, SocialProvider = socialProvider, SamlIndexHash = db.SamlIndexHash,
            TransientCookie = db.UsernameRememberMe == false,
            TwoFactorVerified = verified,
            CreatedAt = now,
            LastSeenAt = now,
            UserAgent = agent.Length > 512 ? agent[..512] : agent,
            CredentialVersion = user.CredentialVersion,
            TenantId = user.TenantId, UserId = user.Id, TokenHash = OpaqueToken.Hash(token), ExpiresAt = expires
        };
        db.Sessions.Add(session);
        client.Audit.ResourceId ??= session.Id;
        // Persist a new user or rehashed password and its session in one transaction.
        try
        {
            await db.SaveChangesAsync(client.Cancellation);
        }
        catch (DbUpdateConcurrencyException)
        {
            // A simultaneous credential change superseded this password rehash.
            return new(401, null);
        }

        if (device != null)
            await device.RememberAsync(client, session, token, session.TransientCookie ? null : expires);
        client.Audit.Issued = true;
        SessionCookie.Write(client, token, session.TransientCookie ? null : expires);
        var response = ProfileMapping.Profile(user);
        return new(200, new SignInOutcome(response, RecoveryCodes: recoveryCodes,
            Redirect: db.UsernameRememberMe.HasValue ? db.UsernameCallback != null : null, Url: db.UsernameCallback));
    }
}

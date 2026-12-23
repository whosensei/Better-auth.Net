using System.Net.Http.Headers;
using Auth.Core.Caching;
using Auth.Core.Sessions;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed record SessionDisplay(Session Session, UserResponse User, bool HasPassword);

internal sealed class SessionReader(AuthDb db, TimeProvider clock, TenantSessionPolicy policy,
    TenantCredentialPolicy credentials, IEnumerable<IAccessTokenCodec> codecs, IEnumerable<ITwoFactorGate> gates,
    IEnumerable<ISignInPolicy> providers, SessionBearer? bearer = null, IAuthReadCache? cache = null)
{
    private Task<Session?>? current;
    private Task<SessionDisplay?>? display;

    internal Task<AuthFailure?> NormalizeAsync(OperationContext client) =>
        bearer != null && db.Current is { } tenant
            ? client.Credentials.NormalizeAsync(client, bearer, tenant, this)
            : Task.FromResult<AuthFailure?>(null);

    internal string AuthenticationMethod(Session session)
    {
        if (session.TwoFactorVerified) return "mfa";
        if (session.SocialProvider is not { } hash) return "pwd";
        return providers.FirstOrDefault(p => p.EnabledHashes.Contains(hash))?.AuthenticationMethod(hash) ?? "federated";
    }

    internal IQueryable<Session> Active()
    {
        var now = clock.GetUtcNow();
        var earliest = now.Subtract(policy.Current.MaximumLifetime);
        var requireVerified = credentials.Current.RequireVerifiedEmail;
        var gate = gates.SingleOrDefault();
        var required = gate?.Required == true || db.Current!.RequireMfa == true;
        var passwordAllowed = db.Current!.AllowPassword;
        var available = gate != null;
        var enabled = providers.SelectMany(provider => provider.EnabledHashes).ToArray();
        return db.Sessions.AsNoTracking().Where(s =>
            !db.Set<DirectoryUser>().Any(u => u.UserId == s.UserId) ||
            db.ActiveAssignments.Any(u => u.UserId == s.UserId &&
                (s.PlatformSessionHash != null || s.Directory == u.Directory)))
            .Where(s => s.ExpiresAt > now &&
            !(s.User.SuspendedUntil > now) && s.CredentialVersion == s.User.CredentialVersion &&
            (s.PlatformSessionHash != null
                ? db.PlatformSessions.Any(p => p.TokenHash == s.PlatformSessionHash && p.AdminId == s.ImpersonatedBy && p.ExpiresAt > now)
                : (s.SocialProvider == null ? passwordAllowed : enabled.Contains(s.SocialProvider)) &&
            (s.CreatedAt == null || s.CreatedAt > earliest) &&
            ((!required && !s.User.TwoFactorEnabled) || (available && s.TwoFactorVerified && s.User.TwoFactorEnabled)) &&
            (!requireVerified || s.User.EmailVerified)));
    }

    // Authentication and the endpoint share a request-scoped lookup.
    internal Task<Session?> CurrentAsync(OperationContext client) => current ??= ReadAsync(client);

    internal Task<SessionDisplay?> DisplayAsync(OperationContext client) => display ??= ReadDisplayAsync(client);

    private async Task<SessionDisplay?> ReadDisplayAsync(OperationContext client)
    {
        if (cache?.CacheSessions != true || db.Database.CurrentTransaction != null)
        {
            var original = await CurrentAsync(client);
            return original == null ? null : new(original, ProfileMapping.Profile(original.User),
                original.User.PasswordHash.Length > 0);
        }

        // Active() is authoritative even on a hit. Only the public profile can come from Redis.
        var query = await FindAsync(client);
        if (query == null) return null;
        var live = await query.Select(s => new
        {
            Session = s, s.User.ProfileVersion, HasPassword = s.User.PasswordHash != ""
        }).SingleOrDefaultAsync(client.Cancellation);
        if (live == null) return null;
        var session = live.Session;
        var deadline = session.ExpiresAt;
        if (session.CreatedAt is { } created && created.Add(policy.Current.MaximumLifetime) < deadline)
            deadline = created.Add(policy.Current.MaximumLifetime);
        var key = $"session:{session.Id:N}:{session.UserId:N}:{Convert.ToHexString(live.ProfileVersion)}";
        var profile = await cache.ReadAsync<UserResponse>(session.TenantId, key, client.Cancellation);
        if (profile == null || profile.Id != session.UserId)
        {
            var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(
                u => u.Id == session.UserId && u.ProfileVersion == live.ProfileVersion, client.Cancellation);
            if (user == null) return null;
            profile = ProfileMapping.Profile(user);
            var remaining = deadline - clock.GetUtcNow();
            var maxAge = TimeSpan.FromMinutes(5);
            await cache.WriteAsync(session.TenantId, key, profile, remaining < maxAge ? remaining : maxAge,
                client.Cancellation);
        }
        if (deadline <= clock.GetUtcNow() || await RecordAsync(client, session) == null) return null;
        return new(session, profile, live.HasPassword);
    }

    private async Task<Session?> ReadAsync(OperationContext client)
    {
        var query = await FindAsync(client);
        if (query == null) return null;
        var session = await query.Include(s => s.User).SingleOrDefaultAsync(client.Cancellation);
        return await RecordAsync(client, session);
    }

    private async Task<IQueryable<Session>?> FindAsync(OperationContext client)
    {
        var query = Active().Where(s => s.PlatformSessionHash == null);
        if (client.Authorization != null)
        {
            var codec = codecs.SingleOrDefault();
            if (codec == null || !AuthenticationHeaderValue.TryParse(client.Authorization, out var header)
                || !header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) || header.Parameter == null)
                return null;

            var subject = await codec.ValidateAsync(header.Parameter, db.Current!.Id, clock.GetUtcNow());
            if (subject == null || subject.TenantId != db.Current.Id)
                return null;
            return query.Where(s => s.Id == subject.SessionId && s.UserId == subject.UserId);
        }
        if (SessionCookie.Read(client) is not { } token)
            return null;
        var hash = OpaqueToken.Hash(token);
        return query.Where(s => s.TokenHash == hash);
    }

    private async Task<Session?> RecordAsync(OperationContext client, Session? session)
    {
        var now = clock.GetUtcNow();
        var cutoff = now - policy.LastSeenInterval;
        if (session != null && (session.LastSeenAt == null || session.LastSeenAt <= cutoff))
        {
            var updated = await db.Sessions.Where(s => s.Id == session.Id && s.ExpiresAt > now &&
                    (s.LastSeenAt == null || s.LastSeenAt <= cutoff))
                .ExecuteUpdateAsync(set => set.SetProperty(s => s.LastSeenAt, now), client.Cancellation);
            // Another request can win the activity update. Accept only a still-active winner.
            session.LastSeenAt = updated == 1 ? now : await Active().Where(s => s.Id == session.Id)
                .Select(s => s.LastSeenAt).SingleOrDefaultAsync(client.Cancellation);
            if (session.LastSeenAt == null) return null;
        }
        if (session != null)
        {
            client.ValidatedSession = session;
            client.Audit.UserId = session.UserId;
            client.Audit.ResourceId = session.Id;
        }
        return session;
    }
}

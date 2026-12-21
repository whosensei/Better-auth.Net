using System.Net.Http.Headers;
using Auth.Core.Sessions;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class SessionReader(AuthDb db, TimeProvider clock, TenantSessionPolicy policy,
    TenantCredentialPolicy credentials, IEnumerable<IAccessTokenCodec> codecs, IEnumerable<ITwoFactorGate> gates,
    IEnumerable<ISignInPolicy> providers, SessionBearer? bearer = null)
{
    private Task<Session?>? current;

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

    private async Task<Session?> ReadAsync(OperationContext client)
    {
        var query = Active().Where(s => s.PlatformSessionHash == null).Include(s => s.User);
        Session? session;
        if ((client.Authorization != null))
        {
            var codec = codecs.SingleOrDefault();
            if (codec == null || !AuthenticationHeaderValue.TryParse(client.Authorization, out var header)
                || !header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) || header.Parameter == null)
                return null;

            var subject = await codec.ValidateAsync(header.Parameter, db.Current!.Id, clock.GetUtcNow());
            if (subject == null || subject.TenantId != db.Current.Id)
                return null;
            session = await query.SingleOrDefaultAsync(s => s.Id == subject.SessionId && s.UserId == subject.UserId,
                client.Cancellation);
        }
        else
        {
            if (SessionCookie.Read(client) is not { } token)
                return null;
            var hash = OpaqueToken.Hash(token);
            session = await query.SingleOrDefaultAsync(s => s.TokenHash == hash, client.Cancellation);
        }

        var now = clock.GetUtcNow();
        if (session != null && (session.LastSeenAt == null || session.LastSeenAt <= now.AddMinutes(-1)))
        {
            var updated = await db.Sessions.Where(s => s.Id == session.Id && s.ExpiresAt > now)
                .ExecuteUpdateAsync(set => set.SetProperty(s => s.LastSeenAt, now), client.Cancellation);
            if (updated == 0)
                return null;
            session.LastSeenAt = now;
        }
        if (session != null)
        {
            client.Audit.UserId = session.UserId;
            client.Audit.ResourceId = session.Id;
        }
        return session;
    }
}

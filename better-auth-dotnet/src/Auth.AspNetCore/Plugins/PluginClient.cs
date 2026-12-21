using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class PluginClient(OperationContext client, SessionReader reader, AccountConfirmation confirmation,
    SessionIssuer issuer, AuthDb db) : IPluginClient
{
    public IPluginState State => client;
    public bool HasAuthorization => client.Authorization != null;

    public async Task<PluginSession?> CurrentAsync() =>
        await reader.CurrentAsync(client) is { } session
            ? new(session.Id, ProfileMapping.Snapshot(session.User), session.SocialProvider, session.CreatedAt, session.ExpiresAt) : null;

    public Task<bool> IsActiveAsync(PluginSession session) =>
        reader.Active().AnyAsync(s => s.Id == session.Id && s.UserId == session.User.Id, client.Cancellation);

    public async Task<(PluginUser? User, AuthFailure? Error)> ConfirmAsync(string? password, bool passwordRequired)
    {
        var check = passwordRequired ? await confirmation.AuthenticateAsync(client, password)
            : await confirmation.ConfirmOwnerAsync(client, password);
        if (check.User == null) return (null, check.Error);
        var owner = check.User;
        if (owner.PasswordHash.Length == 0)
        {
            // Social confirmation uses the session snapshot. Recheck credentials before releasing factor material.
            var current = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == owner.Id &&
                u.CredentialVersion == owner.CredentialVersion && u.PasswordHash == "", client.Cancellation);
            if (current == null) return (null, new(401));
            owner = current;
        }
        return (ProfileMapping.Snapshot(owner), null);
    }

    // Social registration may still be staged. MFA completion uses the owner loaded under the proof lock.
    private User Owner(Guid id) => db.Users.Local.Single(u => u.TenantId == db.Current!.Id && u.Id == id);

    public Task<AuthResult<SignInOutcome>> StartAsync(Guid userId, string provider, bool requireFactor) =>
        issuer.StartAsync(Owner(userId), client, provider, requireFactor);

    public Task<AuthResult<SignInOutcome>> CompleteAsync(Guid userId, string[]? codes, string? provider)
    {
        var user = Owner(userId);
        return issuer.CompleteAsync(user, client, user.TwoFactorEnabled, codes, provider);
    }

    public void ClearSession() => SessionCookie.Clear(client);
}

using Auth.Abstractions;
using Auth.Abstractions.Plugins;

namespace Auth.SqlServer;

internal static class ProfileMapping
{
    internal static PluginUser Snapshot(User user) =>
        new(user.TenantId, Profile(user), user.PasswordHash.Length > 0, user.CredentialVersion,
            user.DeviceTrustVersion, user.SuspendedUntil);

    internal static UserResponse Profile(User user) =>
        new(user.Id, user.Email, user.Name, user.EmailVerified, user.TwoFactorEnabled, user.IsExternal, user.ExternalType, user.Image,
            user.PhoneNumber, user.Username, user.DisplayUsername);

    internal static SessionResponse Session(Session session, Guid currentId) =>
        new(session.Id, session.UserId, session.Id == currentId, session.UserAgent,
            session.CreatedAt, session.LastSeenAt, session.ExpiresAt, session.ImpersonatedBy);
}

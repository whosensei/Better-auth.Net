namespace Auth.AspNetCore;

internal static class SessionCookie
{
    internal const string Name = "__Host-better-auth.session_token";

    internal static void Write(OperationContext client, string token, DateTimeOffset? expires) =>
        client.Store(Name, token, expires);

    internal static void Clear(OperationContext client) =>
        client.Clear(Name);
}

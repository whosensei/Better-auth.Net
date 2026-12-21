namespace Auth.AspNetCore;

internal static class SessionCookie
{
    internal const string Name = "__Host-better-auth.session_token";

    internal static string? Read(OperationContext client) =>
        client.Bearer == null ? client.Read(Name) : client.SessionToken;

    internal static void Write(OperationContext client, string token, DateTimeOffset? expires)
    {
        if (client.Bearer is not { } bearer)
        {
            client.Store(Name, token, expires);
            return;
        }
        var signed = bearer.Sign(token);
        client.Store(bearer.CookieName, signed, expires);
        client.OnCommit(() => client.PublishBearer?.Invoke(Uri.EscapeDataString(signed)));
    }

    internal static void Clear(OperationContext client)
    {
        client.Clear(client.Bearer?.CookieName ?? Name);
        if (client.Bearer != null) client.OnCommit(() => client.PublishBearer?.Invoke(null));
    }
}

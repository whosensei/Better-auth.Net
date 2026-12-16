using Auth.SqlServer;

namespace Auth.AspNetCore;

internal sealed class GetSessionHandler(
    SessionReader reader)
{
    internal async Task<AuthResult<CurrentSession>> HandleAsync(OperationContext client)
    {
        var session = await reader.CurrentAsync(client);
        if (session == null)
            return new(200, null);

        return new(200, new CurrentSession(ProfileMapping.Profile(session.User), ProfileMapping.Session(session, session.Id)));
    }
}

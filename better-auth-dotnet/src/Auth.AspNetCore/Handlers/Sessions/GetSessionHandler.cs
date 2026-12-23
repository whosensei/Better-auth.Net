using Auth.SqlServer;

namespace Auth.AspNetCore;

internal sealed class GetSessionHandler(
    SessionReader reader, SessionSlider slider)
{
    internal async Task<AuthResult<CurrentSession>> HandleAsync(OperationContext client)
    {
        var display = await reader.DisplayAsync(client);
        if (display == null)
            return new(200, null);

        await slider.TryRenewAsync(client);
        return new(200, new CurrentSession(display.User, ProfileMapping.Session(display.Session, display.Session.Id)));
    }
}

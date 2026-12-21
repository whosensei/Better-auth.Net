using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class ProfileHandler(AuthDb db, SessionReader sessions, UsernameRules usernames, TimeProvider clock)
{
    internal static bool ValidFields(string? name, string? image) =>
        name is not { Length: 0 or > 200 } && (image == null || image.Length <= 2048 &&
            Uri.TryCreate(image, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0);

    internal async Task<AuthResult<Confirmation>> UpdateAsync(UpdateProfileRequest input, OperationContext client)
    {
        if (await sessions.CurrentAsync(client) is not { } session) return new(401, null);
        var name = input.Name?.Trim();
        if (name == null && !input.HasImage && input.Username == null && input.DisplayUsername == null || !ValidFields(name, input.Image))
            return new(400, null, "INVALID_PROFILE");

        var user = session.User;
        var original = user.Username;
        if (await usernames.ApplyAsync(user, input.Username, input.DisplayUsername, false, client.Cancellation) is { } error)
            return error.As<Confirmation>();
        var fields = new List<string>();
        if (name != null) fields.Add("Name");
        if (input.HasImage) fields.Add("Image");
        if (input.Username != null) fields.Add("Username");
        if (input.DisplayUsername != null) fields.Add("DisplayUsername");
        client.Audit.Details = string.Join(", ", fields);
        try
        {
            var changed = await db.Users.Where(u => u.Id == session.UserId && u.Username == original &&
                u.CredentialVersion == session.CredentialVersion && !(u.SuspendedUntil > clock.GetUtcNow()))
                .ExecuteUpdateAsync(set =>
                {
                    if (name != null) set.SetProperty(u => u.Name, name);
                    if (input.HasImage) set.SetProperty(u => u.Image, input.Image);
                    if (input.Username != null) set.SetProperty(u => u.Username, user.Username);
                    if (input.DisplayUsername != null) set.SetProperty(u => u.DisplayUsername, user.DisplayUsername);
                }, client.Cancellation);
            return changed == 1 ? new(200, new Confirmation()) : new(409, null);
        }
        catch (Microsoft.Data.SqlClient.SqlException ex) when (ex.Number is 2601 or 2627)
        {
            return UsernameRules.Taken.As<Confirmation>();
        }
    }
}

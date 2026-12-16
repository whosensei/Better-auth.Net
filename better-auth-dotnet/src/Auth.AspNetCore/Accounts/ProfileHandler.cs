using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class ProfileHandler(AuthDb db, SessionReader sessions, TimeProvider clock)
{
    internal static bool ValidFields(string? name, string? image) =>
        name is not { Length: 0 or > 200 } && (image == null || image.Length <= 2048 &&
            Uri.TryCreate(image, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0);

    internal async Task<AuthResult<Confirmation>> UpdateAsync(UpdateProfileRequest input, OperationContext client)
    {
        if (await sessions.CurrentAsync(client) is not { } session) return new(401, null);
        var name = input.Name?.Trim();
        if (name == null && !input.HasImage || !ValidFields(name, input.Image))
            return new(400, null, "INVALID_PROFILE");

        client.Audit.Details = name == null ? "Image" : input.HasImage ? "Name, Image" : "Name";
        var changed = await db.Users.Where(u => u.Id == session.UserId &&
            u.CredentialVersion == session.CredentialVersion && !(u.SuspendedUntil > clock.GetUtcNow()))
            .ExecuteUpdateAsync(set =>
            {
                if (name != null) set.SetProperty(u => u.Name, name);
                if (input.HasImage) set.SetProperty(u => u.Image, input.Image);
            }, client.Cancellation);
        return changed == 1 ? new(200, new Confirmation()) : new(409, null);
    }
}

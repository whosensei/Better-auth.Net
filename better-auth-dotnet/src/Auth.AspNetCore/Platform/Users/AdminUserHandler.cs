using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class AdminUserHandler(AuthDb db, CredentialChanges changes, AuthProtection protection,
    UsernameRules usernames, InvitationRegistry invitations, AuditSubject audit)
{
    internal async Task<AuthResult<Confirmation>> UpdateAsync(Guid id, AdminUserUpdate input, CancellationToken ct)
    {
        var name = input.Name?.Trim();
        if (!ProfileHandler.ValidFields(name, input.Image) || input.Image != null && input.RemoveImage ||
            name == null && input.Email == null && input.EmailVerified == null && input.Image == null && !input.RemoveImage &&
            input.Username == null && input.DisplayUsername == null)
            return new(400, null);
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id, ct);
        if (user == null) return new(404, null);
        if (await usernames.ApplyAsync(user, input.Username, input.DisplayUsername, false, ct) is { } failure)
            return failure.As<Confirmation>();
        var changed = new List<string>();
        if (input.Email != null)
        {
            var email = AccountEmail.Normalize(input.Email);
            if (email == null) return new(400, null);
            if (email != user.Email)
            {
                if (await invitations.ReservedAsync(email, ct)) return new(409, null);
                user.Email = email;
                user.EmailVerified = false;
                changed.Add("Email");
            }
        }
        if (input.EmailVerified is bool verified && verified != user.EmailVerified)
        {
            user.EmailVerified = verified;
            changed.Add("EmailVerified");
        }
        var revoke = changed.Count > 0;
        if (input.Username != null) changed.Add("Username");
        if (input.DisplayUsername != null) changed.Add("DisplayUsername");
        if (revoke) user.DeviceTrustVersion = Guid.NewGuid();
        if (name != null) { user.Name = name; changed.Add("Name"); }
        if (input.Image != null || input.RemoveImage) { user.Image = input.Image; changed.Add("Image"); }
        audit.Details = string.Join(", ", changed);
        return await changes.PersistAsync(user, revoke, ct) ? new(200, new Confirmation()) : new(409, null);
    }

    internal async Task<AuthResult<Confirmation>> PasswordAsync(Guid id, SetUserPasswordRequest input, CancellationToken ct)
    {
        if (!db.Current!.AllowPassword) return new(403, null);
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id, ct);
        if (user == null) return new(404, null);
        if (await protection.CheckNewPasswordAsync(input.Password, ct) is { } failure) return failure.As<Confirmation>();
        if (changes.ReusesPassword(user, input.Password!)) return AuthProtection.Reused().As<Confirmation>();
        user.DeviceTrustVersion = Guid.NewGuid();
        if (!await changes.ChangePasswordAsync(user, input.Password!, ct)) return new(409, null);
        await protection.ClearFailuresAsync(user.Email, ct);
        return new(200, new Confirmation());
    }

    internal async Task<AuthResult<Confirmation>> DeleteAsync(Guid id, CancellationToken ct) =>
        await db.Users.Where(u => u.Id == id).ExecuteDeleteAsync(ct) == 1
            ? new(200, new Confirmation()) : new(404, null);
}

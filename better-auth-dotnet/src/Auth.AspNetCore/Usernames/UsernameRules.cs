using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class UsernameRules(AuthDb db, IEnumerable<UsernameRegistration> registrations)
{
    private readonly UsernameOptions? policy = registrations.SingleOrDefault()?.Resolve(db.Current!.Slug);
    internal bool Enabled => policy != null;
    internal bool SendVerification => policy?.SendVerificationOnSignIn == true;
    internal Uri? VerificationPage => policy?.VerificationPage;

    internal Task<AuthFailure?> ApplySocialAsync(User user, CancellationToken ct) =>
        ApplyAsync(user, policy?.SocialUsername?.Invoke(user.Email, user.Name), null, true, ct);

    internal static AuthFailure Taken => new(400, "USERNAME_IS_ALREADY_TAKEN");

    internal async ValueTask<(string? Key, AuthFailure? Error)> ParseAsync(string? input, CancellationToken ct,
        int status = 400, string? immutable = null)
    {
        if (policy == null) return (null, new(404));
        if (policy.MinUsernameLength < 1 || policy.MaxUsernameLength > 256 ||
            policy.MinUsernameLength > policy.MaxUsernameLength) throw new InvalidOperationException("Invalid username length policy.");
        if (input == null) return (null, new(status, "INVALID_USERNAME"));
        string Normalize() => policy.UsernameNormalization?.Invoke(input) ?? input;
        var value = policy.ValidateUsernameAfterNormalization ? Normalize() : input;
        if (value.Length < policy.MinUsernameLength) return (null, new(status, "USERNAME_TOO_SHORT"));
        if (value.Length > policy.MaxUsernameLength) return (null, new(status, "USERNAME_TOO_LONG"));
        var valid = policy.UsernameValidator is { } validate
            ? await validate(value, ct)
            : value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.');
        if (!valid) return (null, new(status, "INVALID_USERNAME"));
        var key = policy.ValidateUsernameAfterNormalization ? value : Normalize();
        if (immutable != null && immutable != key) return (null, new(status, "USERNAME_IS_IMMUTABLE"));
        // SQL Server pads trailing spaces even under binary collation.
        if (key.Length is 0 or > 256 || key.EndsWith(' ') || key.Any(char.IsControl))
            return (null, new(status, "INVALID_USERNAME"));
        return (key, null);
    }

    internal Task<bool> TakenAsync(string key, Guid except, CancellationToken ct) =>
        db.Users.AnyAsync(u => u.Username == key && u.Id != except, ct);

    internal async Task<AuthFailure?> ApplyAsync(User user, string? username, string? display, bool create,
        CancellationToken ct)
    {
        if (username == null && display == null) return null;
        if (policy == null) return new(400, "USERNAME_DISABLED");
        if (!policy.IncludeDisplayUsername) display = null;
        if (username != null || create && display != null)
        {
            var original = !create && policy.ImmutableUsername ? user.Username : null;
            var (key, error) = await ParseAsync(username ?? display, ct, immutable: original);
            if (error != null && username != null) return error;
            if (key != null)
            {
                if (await TakenAsync(key, user.Id, ct)) return Taken;
                user.Username = key;
            }
        }
        if (!policy.IncludeDisplayUsername) return null;
        var raw = display ?? (create ? username : null);
        if (raw == null) return null;
        string NormalizeDisplay() => policy.DisplayUsernameNormalization?.Invoke(raw) ?? raw;
        var candidate = policy.ValidateDisplayUsernameAfterNormalization ? NormalizeDisplay() : raw;
        if (display != null && policy.DisplayUsernameValidator is { } validate && !await validate(candidate, ct))
            return new(400, "INVALID_DISPLAY_USERNAME");
        var normalized = policy.ValidateDisplayUsernameAfterNormalization ? candidate : NormalizeDisplay();
        if (normalized.Length > 256 || normalized.Any(char.IsControl))
            return new(400, "INVALID_DISPLAY_USERNAME");
        user.DisplayUsername = normalized;
        return null;
    }
}

using System.Net.Mail;

namespace Auth.Core.Credentials;

/// <summary>Canonical mailbox identity used for registration and provider claims.</summary>
public static class AccountEmail
{
    /// <summary>Return the normalized address or null for an invalid mailbox.</summary>
    public static string? Normalize(string? value)
    {
        var email = value?.Trim().ToLowerInvariant();
        return email is { Length: > 0 and <= 254 } && MailAddress.TryCreate(email, out var parsed)
            && parsed.Address == email ? email : null;
    }
}

namespace Auth.Abstractions;

/// <summary>Begin provider authorization or link a verified account.</summary>
public sealed record StartSocialLogin(string Provider, bool Link = false, string? CurrentPassword = null,
    string? InvitationToken = null, string? Issuer = null, bool RequestSignUp = false)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(StartSocialLogin);
}

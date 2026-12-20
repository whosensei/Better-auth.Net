namespace Auth.Abstractions;

/// <summary>Purpose-bound first-factor or credential confirmation request.</summary>
public sealed record EmailChallengeRequest(string Email, string Type = "sign-in", string? CurrentPassword = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(EmailChallengeRequest);
}

/// <summary>Submit a one-time proof. Name applies only to new accounts.</summary>
public sealed record EmailRedemption(string Email, string Code, string? Name = null, string? NewPassword = null, string? PhoneNumber = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(EmailRedemption);
}

/// <summary>Primary authentication by email. MFA uses a separate challenge.</summary>
public interface IPasswordlessService
{
    /// <summary>Send a magic link or numeric code.</summary>
    Task<AuthResult<Confirmation>> SendAsync(EmailChallengeRequest input, CancellationToken cancellation = default);
    /// <summary>Consume a link token or sign-in OTP.</summary>
    Task<AuthResult<SignInOutcome>> SignInAsync(EmailRedemption input, bool magicLink = false, CancellationToken cancellation = default);
    /// <summary>Consume a purpose-specific OTP for a credential change.</summary>
    Task<AuthResult<Confirmation>> ConfirmAsync(string type, EmailRedemption input, CancellationToken cancellation = default);
}

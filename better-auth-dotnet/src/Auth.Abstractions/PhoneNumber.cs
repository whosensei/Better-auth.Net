namespace Auth.Abstractions;

/// <summary>International number including the leading plus.</summary>
public sealed record PhoneRequest(string PhoneNumber)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PhoneRequest);
}

/// <summary>Verify ownership, optionally linking to the current account or suppressing sign-in.</summary>
public sealed record PhoneVerification(string PhoneNumber, string Code, bool UpdatePhoneNumber = false,
    bool DisableSession = false, string? Name = null, string? CurrentPassword = null,
    IReadOnlyDictionary<string, string>? AdditionalFields = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PhoneVerification);
}

/// <summary>Authenticate with a verified number and local password.</summary>
public sealed record PhoneSignIn(string PhoneNumber, string Password)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PhoneSignIn);
}

/// <summary>Replace a password using a recovery code.</summary>
public sealed record PhoneReset(string PhoneNumber, string Otp, string NewPassword)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PhoneReset);
}

/// <summary>Confirm removal of a verified phone login.</summary>
public sealed record PhoneRemoval(string? CurrentPassword = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PhoneRemoval);
}

/// <summary>Tenant-scoped phone credentials. All numbers must be in international format.</summary>
public interface IPhoneNumberService
{
    /// <summary>Send a single-use verification code.</summary>
    Task<AuthResult<Confirmation>> SendOtpAsync(PhoneRequest input, CancellationToken cancellation = default);
    /// <summary>Consume a verification code without changing any account or session. Server only.</summary>
    Task<AuthResult<Confirmation>> ConsumeOtpAsync(string phoneNumber, string code, CancellationToken cancellation = default);
    /// <summary>Verify, sign in or link a number.</summary>
    Task<AuthResult<SignInOutcome>> VerifyAsync(PhoneVerification input, CancellationToken cancellation = default);
    /// <summary>Sign in with a password.</summary>
    Task<AuthResult<SignInOutcome>> SignInAsync(PhoneSignIn input, CancellationToken cancellation = default);
    /// <summary>Request recovery without revealing registration.</summary>
    Task<AuthResult<Confirmation>> RequestPasswordResetAsync(PhoneRequest input, CancellationToken cancellation = default);
    /// <summary>Set or replace a password and revoke sessions.</summary>
    Task<AuthResult<Confirmation>> ResetPasswordAsync(PhoneReset input, CancellationToken cancellation = default);
    /// <summary>Release the current user's number and revoke sessions.</summary>
    Task<AuthResult<Confirmation>> RemoveAsync(PhoneRemoval input, CancellationToken cancellation = default);
}

namespace Auth.Abstractions;

/// <summary>Password recovery.</summary>
public sealed record ResetPasswordRequest(string? Token, string? NewPassword)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ResetPasswordRequest);
}

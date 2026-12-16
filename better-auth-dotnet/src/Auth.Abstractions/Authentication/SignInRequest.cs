namespace Auth.Abstractions;

/// <summary>Password credentials.</summary>
public sealed record SignInRequest(string? Email, string? Password)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SignInRequest);
}

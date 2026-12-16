namespace Auth.Abstractions;

/// <summary>Authenticated password rotation.</summary>
public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ChangePasswordRequest);
}

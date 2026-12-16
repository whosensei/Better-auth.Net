namespace Auth.Abstractions;

/// <summary>Confirmed email change request.</summary>
public sealed record ChangeEmailRequest(string? CurrentPassword, string? NewEmail)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ChangeEmailRequest);
}

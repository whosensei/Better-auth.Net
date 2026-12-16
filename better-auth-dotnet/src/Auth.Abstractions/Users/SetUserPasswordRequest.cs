namespace Auth.Abstractions;

/// <summary>Administrator-selected replacement credential.</summary>
public sealed record SetUserPasswordRequest(string? Password)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SetUserPasswordRequest);
}

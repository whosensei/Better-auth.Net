namespace Auth.Abstractions;

/// <summary>One-time verification proof.</summary>
public sealed record ConfirmEmailRequest(string? Token)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ConfirmEmailRequest);
}

namespace Auth.Abstractions;

/// <summary>Current time-based code.</summary>
public sealed record TotpCode(string Code)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(TotpCode);
}

namespace Auth.Abstractions;

/// <summary>Owner confirmation for a sensitive factor operation.</summary>
public sealed record FactorConfirmation(string? CurrentPassword = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(FactorConfirmation);
}

namespace Auth.Abstractions;

/// <summary>Single-use recovery codes.</summary>
public sealed record BackupCodes(string[] RecoveryCodes)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(BackupCodes);
}

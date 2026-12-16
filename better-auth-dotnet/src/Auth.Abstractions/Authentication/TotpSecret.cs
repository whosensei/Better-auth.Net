namespace Auth.Abstractions;

/// <summary>Base32 authenticator seed supplied by trusted code.</summary>
public sealed record TotpSecret(string? Secret)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(TotpSecret);
}

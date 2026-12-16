namespace Auth.Abstractions;

/// <summary>Sensitive provisioning material for an authenticator app.</summary>
public sealed record TotpProvisioning(string TotpUri, string QrCode)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(TotpProvisioning);
}

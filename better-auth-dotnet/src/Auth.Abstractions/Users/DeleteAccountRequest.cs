namespace Auth.Abstractions;

/// <summary>Reauthenticate before sending a deletion code.</summary>
public sealed record DeleteAccountRequest(string? CurrentPassword = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(DeleteAccountRequest);
}

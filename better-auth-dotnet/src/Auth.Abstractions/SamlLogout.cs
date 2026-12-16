namespace Auth.Abstractions;

/// <summary>Signed HTTP POST binding. RelayState is opaque and never used for navigation.</summary>
public sealed record SamlPost(Uri Destination, string Field, string Message, string RelayState)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SamlPost);
}
/// <summary>SAML single logout in either direction.</summary>
public interface ISamlLogout
{
    /// <summary>Revoke local sessions and create a signed request.</summary>
    Task<AuthResult<SamlPost>> BeginAsync(string providerId, CancellationToken cancellation = default);
    /// <summary>Validate a signed request or correlated response. A response completes with no outgoing form.</summary>
    Task<AuthResult<SamlPost>> ReceiveAsync(string providerId, string message, string relayState, CancellationToken cancellation = default);
}

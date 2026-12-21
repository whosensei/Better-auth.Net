namespace Auth.Abstractions.Plugins;

/// <summary>Encrypted provider configuration with verification state.</summary>
public sealed record StoredProvider(string Id, string Domain, string ProtectedSettings, string Challenge, DateTimeOffset Deadline, bool Verified);

/// <summary>Tenant-bound provider registration and replay protection.</summary>
public interface IProviderStore
{
    /// <summary>Snapshot loaded during tenant binding.</summary>
    IReadOnlyList<StoredProvider> Providers { get; }
    /// <summary>Insert or replace a pending registration using compare and swap.</summary>
    Task<bool> SaveAsync(StoredProvider provider, string? expectedChallenge, int limit, CancellationToken ct);
    /// <summary>Remove the selected provider version.</summary>
    Task<bool> DeleteAsync(string id, string challenge, CancellationToken ct);
    /// <summary>Reserve a unique assertion or message until expiration.</summary>
    Task<bool> ReserveAsync(string hash, DateTimeOffset expires, DateTimeOffset now, CancellationToken ct);
    /// <summary>Bind an assertion session index digest to the sign-in in this operation.</summary>
    void SetSessionIndex(string hash);
    /// <summary>Revoke local sessions and pending MFA for a SAML principal.</summary>
    Task RevokeAsync(string policy, Guid owner, CancellationToken ct, string[]? indexes = null);
}
